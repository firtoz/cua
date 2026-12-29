// SPDX-License-Identifier: MIT

//! The compositor still uses the classic Cua cursor path after upstream
//! retired its overlay motion engine. Keep only the parameters it consumes.
use super::dubins::PathPlanner;

#[derive(Clone)]
pub(super) struct MotionConfig {
    peak_speed: f64,
    min_start_speed: f64,
    min_end_speed: f64,
    turn_radius: f64,
    glide_duration_ms: f64,
    spring: f64,
    idle_hide_ms: f64,
}

impl Default for MotionConfig {
    fn default() -> Self {
        Self {
            peak_speed: 900.0,
            min_start_speed: 300.0,
            min_end_speed: 200.0,
            turn_radius: 80.0,
            glide_duration_ms: 0.0,
            spring: 0.72,
            idle_hide_ms: cua_driver_core::agent_cursor::default_idle_hide_ms(),
        }
    }
}

struct Spring {
    ox: f64,
    oy: f64,
    vx: f64,
    vy: f64,
}
use serde_json::{json, Value};

const IDLE_FADE_MS: f64 = 180.0;

/// The overlay's glide speed at `path_fraction` of a path.
fn glide_speed(motion: &MotionConfig, path_fraction: f64, path_length: f64) -> f64 {
    if motion.glide_duration_ms > 0.0 {
        return path_length.max(1.0) / (motion.glide_duration_ms / 1000.0);
    }
    let fraction = path_fraction.clamp(0.0, 1.0);
    let profile = 16.0 * fraction * fraction * (1.0 - fraction) * (1.0 - fraction);
    let floor = if fraction < 0.5 {
        motion.min_start_speed
    } else {
        motion.min_end_speed
    };
    (floor + (motion.peak_speed - floor) * profile).max(floor)
}

/// Advances the overlay's settling spring; true once it has come to rest.
fn settle(spring: &mut Spring, motion: &MotionConfig, dt: f64) -> bool {
    let substeps = 4;
    let sdt = dt / f64::from(substeps);
    for _ in 0..substeps {
        spring.vx += (-motion.spring * 400.0 * spring.ox - motion.spring * 20.0 * spring.vx) * sdt;
        spring.vy += (-motion.spring * 400.0 * spring.oy - motion.spring * 20.0 * spring.vy) * sdt;
        spring.ox += spring.vx * sdt;
        spring.oy += spring.vy * sdt;
    }
    spring.ox.hypot(spring.oy) < 0.3 && spring.vx.hypot(spring.vy) < 2.0
}

pub fn idle_configuration(motion: &MotionConfig) -> Value {
    json!({"idle_hide_ms":motion.idle_hide_ms,"fade_ms":IDLE_FADE_MS})
}

/// All coordinates are native client points, not graphic-anchor positions.
/// A Dubins curve leaving the owned client uses a disclosed straight path;
/// events must never enter unrelated windows merely to draw an attractive arc.
pub fn plan(
    motion: &MotionConfig,
    start: (f64, f64),
    end: (f64, f64),
    size: (f64, f64),
) -> anyhow::Result<Value> {
    let inside = |p: (f64, f64)| {
        p.0.is_finite()
            && p.1.is_finite()
            && p.0 >= 0.0
            && p.1 >= 0.0
            && p.0 < size.0
            && p.1 < size.1
    };
    anyhow::ensure!(inside(start) && inside(end), "invalid_motion_coordinates");
    let straight = (end.1 - start.1).atan2(end.0 - start.0);
    for bounded in [false, true] {
        let heading = if bounded {
            straight
        } else {
            std::f64::consts::FRAC_PI_4
        };
        let path = PathPlanner::plan(
            start.0,
            start.1,
            heading,
            end.0,
            end.1,
            heading,
            motion.turn_radius,
        );
        let clock_length = path.length.max(1.0);
        let mut distance = 0.0;
        let mut elapsed = 0.0;
        let mut frames = vec![json!([start.0, start.1, 0.0])];
        while distance < clock_length && frames.len() < 512 {
            let speed = glide_speed(motion, distance / clock_length, clock_length);
            let remaining = (clock_length - distance) / speed;
            let step = (1.0_f64 / 60.0).min(remaining);
            elapsed += step;
            distance = if remaining <= 1.0 / 60.0 {
                clock_length
            } else {
                (distance + speed * step).min(clock_length)
            };
            let sample = path.sample(distance);
            if !inside((sample.x, sample.y)) || elapsed > 5.001 || !elapsed.is_finite() {
                break;
            }
            frames.push(json!([sample.x, sample.y, elapsed * 1000.0]));
            if distance >= clock_length {
                // Exact endpoint rather than floating-point solver residue.
                *frames.last_mut().unwrap() = json!([end.0, end.1, elapsed * 1000.0]);
                let impulse = if motion.glide_duration_ms > 0.0 {
                    motion.min_end_speed
                } else {
                    speed
                };
                let mut spring = Spring {
                    ox: 0.0,
                    oy: 0.0,
                    vx: impulse * 0.5 * sample.heading.cos(),
                    vy: impulse * 0.5 * sample.heading.sin(),
                };
                let mut visual = vec![json!([0.0, 0.0, 0.0])];
                for index in 1..=300 {
                    let settled = settle(&mut spring, motion, 1.0 / 60.0);
                    visual.push(if settled {
                        json!([0.0, 0.0, f64::from(index) * 1000.0 / 60.0])
                    } else {
                        json!([spring.ox, spring.oy, f64::from(index) * 1000.0 / 60.0])
                    });
                    if settled {
                        break;
                    }
                }
                anyhow::ensure!(
                    visual.last().unwrap()[0] == 0.0 && visual.last().unwrap()[1] == 0.0,
                    "native_visual_spring_unavailable"
                );
                return Ok(
                    json!({"frames":frames,"visual_frames":visual,"bounded_linear_fallback":bounded}),
                );
            }
        }
    }
    anyhow::bail!("native_motion_path_unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_plan_has_exact_endpoint_fixed_time_and_bounded_intermediate_points() {
        let m = MotionConfig {
            glide_duration_ms: 700.0,
            ..Default::default()
        };
        let p = plan(&m, (100.0, 100.0), (400.0, 300.0), (600.0, 500.0)).unwrap();
        let frames = p["frames"].as_array().unwrap();
        assert!(frames.len() > 30);
        let last = frames.last().unwrap();
        assert_eq!(
            (last[0].as_f64().unwrap(), last[1].as_f64().unwrap()),
            (400.0, 300.0)
        );
        assert!((last[2].as_f64().unwrap() - 700.0).abs() < 0.001);
        assert!(frames
            .windows(2)
            .all(|f| f[0][2].as_f64().unwrap() < f[1][2].as_f64().unwrap()));
    }
    #[test]
    fn subpoint_glide_uses_shared_minimum_length_clock() {
        let motion = MotionConfig {
            glide_duration_ms: 700.0,
            turn_radius: 1.0,
            ..Default::default()
        };
        let plan = plan(&motion, (100.0, 100.0), (100.4, 100.4), (600.0, 500.0)).unwrap();
        let frames = plan["frames"].as_array().unwrap();
        let last = frames.last().unwrap();
        assert!((last[2].as_f64().unwrap() - 700.0).abs() < 0.001, "{last}");
    }
    #[test]
    fn visual_spring_changes_settling_but_not_native_trajectory() {
        let gentle = MotionConfig {
            spring: 0.3,
            glide_duration_ms: 700.0,
            ..Default::default()
        };
        let stiff = MotionConfig {
            spring: 1.0,
            ..gentle.clone()
        };
        let a = plan(&gentle, (100.0, 100.0), (400.0, 300.0), (600.0, 500.0)).unwrap();
        let b = plan(&stiff, (100.0, 100.0), (400.0, 300.0), (600.0, 500.0)).unwrap();
        assert_eq!(a["frames"], b["frames"]);
        let ta = a["visual_frames"].as_array().unwrap();
        let tb = b["visual_frames"].as_array().unwrap();
        assert!(ta.len() > tb.len());
        assert_ne!(ta[5], tb[5]);
        for tail in [ta, tb] {
            assert!(tail.len() <= 301);
            assert_eq!(tail.last().unwrap()[0], 0.0);
            assert_eq!(tail.last().unwrap()[1], 0.0);
            assert!(tail
                .windows(2)
                .all(|f| f[0][2].as_f64().unwrap() < f[1][2].as_f64().unwrap()));
        }
    }
    #[test]
    fn unsafe_curve_has_disclosed_in_window_path_and_invalid_endpoint_refuses() {
        let m = MotionConfig {
            turn_radius: 1000.0,
            ..Default::default()
        };
        let p = plan(&m, (1.0, 18.0), (18.0, 1.0), (20.0, 20.0)).unwrap();
        assert_eq!(p["bounded_linear_fallback"], true);
        for f in p["frames"].as_array().unwrap() {
            assert!(
                f[0].as_f64().unwrap() >= 0.0
                    && f[0].as_f64().unwrap() < 20.0
                    && f[1].as_f64().unwrap() >= 0.0
                    && f[1].as_f64().unwrap() < 20.0
            );
        }
        assert!(plan(&m, (1.0, 1.0), (20.0, 10.0), (20.0, 20.0)).is_err());
    }
}

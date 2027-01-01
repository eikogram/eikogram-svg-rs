//! Minimal 2D affine transforms for the SVG compatibility helpers.
//!
//! The coefficient layout is the SVG `matrix(a b c d e f)` convention:
//!
//! ```text
//! | a c e |
//! | b d f |
//! | 0 0 1 |
//! ```
//!
//! so a point `(x, y)` maps to `(a*x + c*y + e, b*x + d*y + f)` and
//! `A * B` applies `B` first. The semantics match `kurbo::Affine` (the type
//! the upstream Photocraft helpers use), without adding a geometry dependency.

use std::ops::Mul;

/// A point in two dimensions.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

impl Point {
    /// A point at `(x, y)`.
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Point { x, y }
    }
}

/// A 2D affine transform.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Affine([f64; 6]);

impl Affine {
    /// The identity transform.
    pub const IDENTITY: Affine = Affine::scale(1.0);

    /// Builds a transform from `[a, b, c, d, e, f]`.
    #[must_use]
    pub const fn new(coeffs: [f64; 6]) -> Self {
        Affine(coeffs)
    }

    /// The six coefficients `[a, b, c, d, e, f]`.
    #[must_use]
    pub const fn as_coeffs(self) -> [f64; 6] {
        self.0
    }

    /// Uniform scaling by `s`.
    #[must_use]
    pub const fn scale(s: f64) -> Self {
        Affine([s, 0.0, 0.0, s, 0.0, 0.0])
    }

    /// Non-uniform scaling by `(sx, sy)`.
    #[must_use]
    pub const fn scale_non_uniform(sx: f64, sy: f64) -> Self {
        Affine([sx, 0.0, 0.0, sy, 0.0, 0.0])
    }

    /// Translation by `(tx, ty)`.
    #[must_use]
    pub const fn translate(tx: f64, ty: f64) -> Self {
        Affine([1.0, 0.0, 0.0, 1.0, tx, ty])
    }

    /// Rotation by `theta` radians (positive X turns toward positive Y).
    #[must_use]
    pub fn rotate(theta: f64) -> Self {
        let (sin, cos) = theta.sin_cos();
        Affine([cos, sin, -sin, cos, 0.0, 0.0])
    }

    /// Applies the transform to a point.
    #[must_use]
    pub fn apply(self, point: Point) -> Point {
        Point::new(
            self.0[0] * point.x + self.0[2] * point.y + self.0[4],
            self.0[1] * point.x + self.0[3] * point.y + self.0[5],
        )
    }
}

impl Default for Affine {
    fn default() -> Self {
        Affine::IDENTITY
    }
}

impl Mul<Point> for Affine {
    type Output = Point;

    fn mul(self, point: Point) -> Point {
        self.apply(point)
    }
}

impl Mul for Affine {
    type Output = Affine;

    fn mul(self, other: Affine) -> Affine {
        Affine([
            self.0[0] * other.0[0] + self.0[2] * other.0[1],
            self.0[1] * other.0[0] + self.0[3] * other.0[1],
            self.0[0] * other.0[2] + self.0[2] * other.0[3],
            self.0[1] * other.0[2] + self.0[3] * other.0[3],
            self.0[0] * other.0[4] + self.0[2] * other.0[5] + self.0[4],
            self.0[1] * other.0[4] + self.0[3] * other.0[5] + self.0[5],
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_leaves_points_alone() {
        let p = Point::new(3.0, -4.0);
        assert_eq!(Affine::IDENTITY * p, p);
        assert_eq!(
            Affine::IDENTITY * Affine::translate(2.0, 3.0),
            Affine::translate(2.0, 3.0)
        );
    }

    #[test]
    fn composition_applies_the_right_operand_first() {
        let p = Point::new(1.0, 2.0);
        let m = Affine::translate(10.0, 0.0) * Affine::scale(2.0);
        assert_eq!(m * p, Point::new(12.0, 4.0));
        assert_eq!(
            (Affine::scale(2.0) * Affine::translate(10.0, 0.0)) * p,
            Point::new(22.0, 4.0)
        );
    }

    #[test]
    fn rotation_and_non_uniform_scale_follow_the_coefficient_layout() {
        let quarter = Affine::rotate(std::f64::consts::FRAC_PI_2);
        let p = quarter * Point::new(1.0, 0.0);
        assert!((p.x - 0.0).abs() < 1e-12 && (p.y - 1.0).abs() < 1e-12);
        let m = Affine::scale_non_uniform(2.0, 3.0);
        assert_eq!(m.as_coeffs(), [2.0, 0.0, 0.0, 3.0, 0.0, 0.0]);
        assert_eq!(m * Point::new(1.0, 1.0), Point::new(2.0, 3.0));
    }
}

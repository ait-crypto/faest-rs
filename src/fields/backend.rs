//! Select the large field implementation.

#[cfg(not(all(
    feature = "opt-simd",
    target_feature = "avx2",
    target_feature = "pclmulqdq"
)))]
pub(crate) use super::large_fields as build_default;
#[cfg(all(
    feature = "opt-simd",
    target_feature = "avx2",
    target_feature = "pclmulqdq"
))]
pub(crate) use super::x86_simd_large_fields as build_default;

// dynamic detection
#[cfg(all(
    feature = "opt-simd",
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, not(all(target_feature = "avx2", target_feature = "pclmulqdq")))
))]
pub(crate) mod x86 {
    cpufeatures::new!(features, "avx2", "pclmulqdq");

    pub(crate) use features::get as available;
}

/// Dispatch field implementation supported by the target CPU.
/// 
/// Uses static dispatch whenever required CPU features are known to be supported, otherwise it selects the field backend at runtime.
pub(crate) enum FieldBackend {
    /// Portable, or x86 SIMD when the build already requires its CPU features.
    BuildDefault,
    /// x86 SIMD selected by the runtime CPU check.
    #[cfg(all(
        feature = "opt-simd",
        any(target_arch = "x86", target_arch = "x86_64"),
        not(all(target_feature = "avx2", target_feature = "pclmulqdq"))
    ))]
    X86,
}

impl FieldBackend {
    #[inline]
    pub(crate) fn select() -> Self {
        #[cfg(all(
            feature = "opt-simd",
            any(target_arch = "x86", target_arch = "x86_64"),
            not(all(target_feature = "avx2", target_feature = "pclmulqdq"))
        ))]
        if x86::available() {
            return Self::X86;
        }

        Self::BuildDefault
    }
}

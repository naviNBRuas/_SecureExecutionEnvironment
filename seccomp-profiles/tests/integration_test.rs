use seccomp_profiles::{seccomp_profile_load_builtin, seccomp_profile_compile};
// Probe for SeccompConfig
// use seccompiler::SeccompConfig; 

#[test]
fn test_builtin_profile_compile() {
    let profile = seccomp_profile_load_builtin("strict").expect("Failed to load strict profile");
    assert_eq!(profile.name, "strict");
    
    let result = seccomp_profile_compile(&profile);
    assert!(result.is_ok(), "Strict profile failed to compile: {:?}", result.err());

    let profile_web = seccomp_profile_load_builtin("web-server").expect("Failed to load web-server profile");
    let result_web = seccomp_profile_compile(&profile_web);
    assert!(result_web.is_ok(), "Web-server profile failed to compile: {:?}", result_web.err());
}

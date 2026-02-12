use process_sandbox::{ProcessSandbox, SandboxConfig, SandboxNamespaceFlags};
use nix::unistd::{Uid, Gid};

#[test]
fn test_basic_exec() {
    let sandbox = ProcessSandbox::new();
    let config = SandboxConfig::default();
    
    // Simply run "echo hello"
    let result = sandbox.exec(&config, "/bin/echo", &["hello".to_string()]);
    
    assert!(result.is_ok());
    let res = result.unwrap();
    assert_eq!(res.exit_code, Some(0));
}

#[test]
fn test_pid_isolation() {
    // Requires root or unprivileged user namespace support. 
    // We'll try user namespace + pid namespace.
    let sandbox = ProcessSandbox::new();
    let mut config = SandboxConfig::default();
    config.namespaces = SandboxNamespaceFlags::PID | SandboxNamespaceFlags::USER;
    
    // Map current user to root inside container
    config.uid_map_inside = 0;
    config.uid_map_outside = Uid::current().as_raw();
    config.gid_map_inside = 0;
    config.gid_map_outside = Gid::current().as_raw();
    
    // Run "ps" or check /proc/self/pid
    // We'll run a shell command to print pid
    let result = sandbox.exec(&config, "/bin/sh", &["-c".to_string(), "echo $$".to_string()]);
    
    assert!(result.is_ok());
    assert_eq!(result.unwrap().exit_code, Some(0));
}

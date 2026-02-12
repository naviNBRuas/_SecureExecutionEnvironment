#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../../include/runtime-policy-enforcer/enforcer.h"

int audit_count = 0;

void audit_callback(const PolicyViolationInfo* info) {
    audit_count++;
    printf("AUDIT: Action=%d Type=%d Resource=%s Op=%s Msg=%s\n", 
           info->action, info->policy_type, info->resource, info->operation, info->message);
}

void create_test_policy(const char* filename) {
    FILE* f = fopen(filename, "w");
    if (!f) {
        perror("Failed to create test policy file");
        exit(1);
    }
    fprintf(f, 
        "name: integration-test\n"
        "rules:\n"
        "  - name: allow-tmp\n"
        "    type: file\n"
        "    action: allow\n"
        "    resources:\n"
        "      - \"/tmp/test_*.txt\"\n"
        "    operations: [read, write]\n"
        "\n"
        "  - name: allow-local-net\n"
        "    type: network\n"
        "    action: allow\n"
        "    protocol: tcp\n"
        "    direction: connect\n"
        "    addresses:\n"
        "      - \"192.168.1.0/24\"\n"
        "    ports: [80]\n"
        "\n"
        "  - name: deny-root\n"
        "    type: file\n"
        "    action: deny\n"
        "    resources:\n"
        "      - \"/root/**\"\n"
        "    operations: [read]\n"
    );
    fclose(f);
}

#define ASSERT_EQ(actual, expected, msg) \
    do { \
        if ((actual) != (expected)) { \
            fprintf(stderr, "FAIL: %s (Expected %d, got %d)\n", msg, (expected), (actual)); \
            exit(1); \
        } else { \
            printf("PASS: %s\n", msg); \
        } \
    } while(0)

int main() {
    const char* policy_file = "integration_test_policy.yaml";
    
    printf("Creating test policy...\n");
    create_test_policy(policy_file);

    printf("Initializing Policy Enforcer...\n");
    PolicyEnforcer* enforcer = policy_enforcer_new();
    if (!enforcer) {
        fprintf(stderr, "Failed to create enforcer\n");
        return 1;
    }

    // Set audit handler
    policy_set_audit_handler(enforcer, audit_callback);

    printf("Loading policy...\n");
    Policy* policy = policy_load(policy_file);
    if (!policy) {
        fprintf(stderr, "Failed to load policy\n");
        policy_enforcer_free(enforcer);
        return 1;
    }

    if (policy_enforcer_apply(enforcer, policy) != 0) {
        fprintf(stderr, "Failed to apply policy\n");
        policy_enforcer_free(enforcer);
        policy_free(policy);
        return 1;
    }

    // --- File Tests ---
    printf("\n--- File Tests ---\n");
    ASSERT_EQ(policy_check_file(enforcer, "/tmp/test_1.txt", "read"), 1, "Allow reading /tmp/test_1.txt");
    ASSERT_EQ(policy_check_file(enforcer, "/tmp/test_1.txt", "write"), 1, "Allow writing /tmp/test_1.txt");
    ASSERT_EQ(policy_check_file(enforcer, "/tmp/test_1.txt", "execute"), 0, "Deny executing /tmp/test_1.txt");
    ASSERT_EQ(policy_check_file(enforcer, "/var/secret", "read"), 0, "Deny reading /var/secret");
    ASSERT_EQ(policy_check_file(enforcer, "/root/secret", "read"), 0, "Explicitly deny reading /root/secret");

    // --- Network Tests ---
    printf("\n--- Network Tests ---\n");
    // Match 192.168.1.0/24 port 80
    ASSERT_EQ(policy_check_network(enforcer, "tcp", "192.168.1.5", 80, "connect"), 1, "Allow connect to 192.168.1.5:80");
    
    // Wrong port
    ASSERT_EQ(policy_check_network(enforcer, "tcp", "192.168.1.5", 8080, "connect"), 0, "Deny connect to 192.168.1.5:8080");
    
    // Wrong IP (outside CIDR)
    ASSERT_EQ(policy_check_network(enforcer, "tcp", "10.0.0.1", 80, "connect"), 0, "Deny connect to 10.0.0.1:80");
    
    // Wrong protocol
    ASSERT_EQ(policy_check_network(enforcer, "udp", "192.168.1.5", 80, "connect"), 0, "Deny UDP connect");

    // --- Stats Tests ---
    printf("\n--- Stats Tests ---\n");
    PolicyStats stats;
    if (policy_get_stats(enforcer, &stats) == 0) {
        printf("Stats retrieved:\n");
        printf("  Performed: %lu\n", stats.checks_performed);
        printf("  Allowed:   %lu\n", stats.checks_allowed);
        printf("  Denied:    %lu\n", stats.checks_denied);
        printf("  Violations:%lu\n", stats.violations);
        
        ASSERT_EQ(stats.checks_performed, 9, "Total checks");
        ASSERT_EQ(stats.checks_allowed, 3, "Allowed checks");
        ASSERT_EQ(stats.checks_denied, 6, "Denied checks");
        ASSERT_EQ(stats.violations, 6, "Violations logged");
        ASSERT_EQ(audit_count, 6, "Audit callback count");
    } else {
        fprintf(stderr, "FAIL: Could not retrieve stats\n");
    }

    // Cleanup
    policy_enforcer_free(enforcer);
    policy_free(policy);
    unlink(policy_file);

    printf("\nAll tests passed!\n");
    return 0;
}

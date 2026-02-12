#ifndef OCI_RUNTIME_ADAPTER_H
#define OCI_RUNTIME_ADAPTER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/* Opaque types */
typedef struct oci_runtime oci_runtime_t;
typedef struct oci_spec oci_spec_t;
typedef struct oci_container oci_container_t;

/* Container states */
typedef enum {
    OCI_STATE_CREATING,
    OCI_STATE_CREATED,
    OCI_STATE_RUNNING,
    OCI_STATE_STOPPED,
    OCI_STATE_PAUSED
} oci_state_t;

/* Container status structure */
typedef struct {
    char *id;
    oci_state_t state;
    int pid;
    char *bundle_path;
} oci_status_t;

/* Runtime management */
oci_runtime_t *oci_runtime_new(void);
void oci_runtime_free(oci_runtime_t *runtime);

/* Error handling */
/* Returns the length of the error message copied. Buffer must be allocated by caller. */
int oci_get_last_error(char *buffer, size_t length);

/* Spec management */
oci_spec_t *oci_spec_load(const char *path);
void oci_spec_free(oci_spec_t *spec);

/* Container lifecycle */
oci_container_t *oci_runtime_create(oci_runtime_t *runtime, const char *id, oci_spec_t *spec, const char *bundle_path);
int oci_runtime_start(oci_runtime_t *runtime, const char *id);
int oci_runtime_kill(oci_runtime_t *runtime, const char *id, int signal);
int oci_runtime_delete(oci_runtime_t *runtime, const char *id);
int oci_runtime_pause(oci_runtime_t *runtime, const char *id);
int oci_runtime_resume(oci_runtime_t *runtime, const char *id);

/* Returns 0 on success, -1 on failure */
int oci_runtime_status_get(oci_runtime_t *runtime, const char *id, oci_status_t *status_out);

/* Helper to free strings allocated in oci_status_t by oci_runtime_status_get */
void oci_status_free_members(oci_status_t *status);

#ifdef __cplusplus
}
#endif

#endif // OCI_RUNTIME_ADAPTER_H

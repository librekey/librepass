#ifndef LIBREPASS_HID_MACOS_H
#define LIBREPASS_HID_MACOS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Callback invoked (on the IOHIDUserDevice dispatch queue) for every OUTPUT
 * report sent by the host to the virtual device (e.g. CTAPHID packets sent
 * via IOHIDDeviceSetReport). */
typedef void (*lp_hid_output_cb_t)(void *ctx, const uint8_t *report, size_t len);

/* Create and activate a virtual IOHIDUserDevice. Returns NULL on failure and
 * writes a human-readable reason into errbuf. */
void *lp_hid_create(const uint8_t *desc, size_t desc_len, const char *product,
                    uint16_t vid, uint16_t pid,
                    lp_hid_output_cb_t cb, void *ctx,
                    char *errbuf, size_t errlen);

/* Deliver an INPUT report to the host. Returns 0 on success. */
int lp_hid_send_report(void *handle, const uint8_t *report, size_t len);

/* Cancel and release the device (safe to call with NULL). */
void lp_hid_destroy(void *handle);

#ifdef __cplusplus
}
#endif

#endif /* LIBREPASS_HID_MACOS_H */
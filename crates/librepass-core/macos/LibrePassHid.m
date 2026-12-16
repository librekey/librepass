// Objective-C shim around IOHIDUserDevice (IOKit) for LibrePass.
//
// Kept deliberately small so the Rust side only needs plain C FFI: the
// block-based IOHIDUserDevice callbacks are bridged to a C function pointer.
//
// Note: since macOS 10.15 creating a user-space virtual HID device requires
// the entitlement "com.apple.developer.hid.virtual.device". Without it
// IOHIDUserDeviceCreateWithProperties returns NULL; the caller reports that
// as a clean, actionable error.

#import <Foundation/Foundation.h>
#import <IOKit/hidsystem/IOHIDUserDevice.h>
#import <mach/mach_time.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "librepass_hid.h"

typedef struct LPHandle {
    IOHIDUserDeviceRef device;
    lp_hid_output_cb_t cb;
    void *ctx;
} LPHandle;

static void lp_set_number(CFMutableDictionaryRef dict, CFStringRef key, int32_t value) {
    CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &value);
    if (num != NULL) {
        CFDictionarySetValue(dict, key, num);
        CFRelease(num);
    }
}

void *lp_hid_create(const uint8_t *desc, size_t desc_len, const char *product,
                    uint16_t vid, uint16_t pid,
                    lp_hid_output_cb_t cb, void *ctx,
                    char *errbuf, size_t errlen) {
    @autoreleasepool {
        if (errbuf != NULL && errlen > 0) {
            errbuf[0] = '\0';
        }
        if (desc == NULL || desc_len == 0) {
            if (errbuf != NULL && errlen > 0) {
                snprintf(errbuf, errlen, "empty HID report descriptor");
            }
            return NULL;
        }

        CFMutableDictionaryRef props = CFDictionaryCreateMutable(
            kCFAllocatorDefault, 0,
            &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        if (props == NULL) {
            if (errbuf != NULL && errlen > 0) {
                snprintf(errbuf, errlen, "failed to allocate HID properties dictionary");
            }
            return NULL;
        }

        CFDataRef rdesc = CFDataCreate(kCFAllocatorDefault, desc, (CFIndex)desc_len);
        if (rdesc != NULL) {
            CFDictionarySetValue(props, CFSTR("ReportDescriptor"), rdesc);
            CFRelease(rdesc);
        }
        CFStringRef prod = CFStringCreateWithCString(
            kCFAllocatorDefault, product != NULL ? product : "LibrePass",
            kCFStringEncodingUTF8);
        if (prod != NULL) {
            CFDictionarySetValue(props, CFSTR("Product"), prod);
            CFRelease(prod);
        }
        CFDictionarySetValue(props, CFSTR("Manufacturer"), CFSTR("LibrePass"));
        CFDictionarySetValue(props, CFSTR("Transport"), CFSTR("USB"));
        lp_set_number(props, CFSTR("VendorID"), (int32_t)vid);
        lp_set_number(props, CFSTR("ProductID"), (int32_t)pid);
        lp_set_number(props, CFSTR("PrimaryUsagePage"), 0xF1D0);
        lp_set_number(props, CFSTR("PrimaryUsage"), 0x01);
        lp_set_number(props, CFSTR("VersionNumber"), 1);

        IOHIDUserDeviceRef device = IOHIDUserDeviceCreateWithProperties(
            kCFAllocatorDefault, props, 0);
        CFRelease(props);

        if (device == NULL) {
            if (errbuf != NULL && errlen > 0) {
                snprintf(errbuf, errlen,
                    "IOHIDUserDeviceCreateWithProperties failed: macOS only allows user-space virtual HID "
                    "devices for processes signed with the com.apple.developer.hid.virtual.device entitlement "
                    "(see docs/platforms.md). Use `--transport tcp` or the CLI simulation commands instead.");
            }
            return NULL;
        }

        LPHandle *handle = (LPHandle *)calloc(1, sizeof(LPHandle));
        if (handle == NULL) {
            CFRelease(device);
            if (errbuf != NULL && errlen > 0) {
                snprintf(errbuf, errlen, "out of memory");
            }
            return NULL;
        }
        handle->device = device;
        handle->cb = cb;
        handle->ctx = ctx;

        // Bridge the block-based callback to the C function pointer. Values
        // are captured by copy so the block stays valid after `handle` dies.
        lp_hid_output_cb_t cb_copy = cb;
        void *ctx_copy = ctx;
        IOHIDUserDeviceRegisterSetReportBlock(device,
            ^IOReturn(IOHIDReportType type, uint32_t reportID, const uint8_t *report, CFIndex reportLength) {
                (void)type;
                (void)reportID;
                if (cb_copy != NULL && report != NULL && reportLength > 0) {
                    cb_copy(ctx_copy, report, (size_t)reportLength);
                }
                return kIOReturnSuccess;
            });

        dispatch_queue_t queue = dispatch_queue_create("dev.librepass.hid", DISPATCH_QUEUE_SERIAL);
        IOHIDUserDeviceSetDispatchQueue(device, queue);
        IOHIDUserDeviceSetCancelHandler(device, ^{
            CFRelease(device);
        });
        IOHIDUserDeviceActivate(device);
        return handle;
    }
}

int lp_hid_send_report(void *handle_ptr, const uint8_t *report, size_t len) {
    LPHandle *handle = (LPHandle *)handle_ptr;
    if (handle == NULL || handle->device == NULL || report == NULL) {
        return -1;
    }
    IOReturn r = IOHIDUserDeviceHandleReportWithTimeStamp(
        handle->device, mach_absolute_time(), report, (CFIndex)len);
    return r == kIOReturnSuccess ? 0 : -1;
}

void lp_hid_destroy(void *handle_ptr) {
    LPHandle *handle = (LPHandle *)handle_ptr;
    if (handle == NULL) {
        return;
    }
    if (handle->device != NULL) {
        IOHIDUserDeviceCancel(handle->device);
    }
    free(handle);
}
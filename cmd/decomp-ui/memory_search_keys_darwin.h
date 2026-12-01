#pragma once
#import <AppKit/AppKit.h>
#include <objc/runtime.h>

typedef void (*DecompWindowSendEvent)(NSWindow *, SEL, NSEvent *);
static DecompWindowSendEvent decomp_original_send_event;
static int (*decomp_dispatch_memory_search_key)(int, int);
static NSInteger decomp_workbench_window_number;

// The listing's NSTextView receives plain keys before NSWindow.keyDown.
static void decomp_memory_search_send_event(NSWindow *window, SEL selector, NSEvent *event) {
    const NSEventModifierFlags modifiers = NSEventModifierFlagCommand |
        NSEventModifierFlagControl | NSEventModifierFlagOption | NSEventModifierFlagShift;
    if (event.type == NSEventTypeKeyDown && window.windowNumber == decomp_workbench_window_number &&
        !(event.modifierFlags & modifiers)) {
        switch (event.keyCode) {
            case 1:  // S
            case 36: // Return
            case 49: // Space
            case 76: // Keypad Enter
            case 115: // Home
            case 116: // Page Up
            case 119: // End
            case 121: // Page Down
            case 125: // Down
            case 126: // Up
                if (decomp_dispatch_memory_search_key(event.keyCode, event.isARepeat)) return;
                break;
            default:
                break;
        }
    }
    decomp_original_send_event(window, selector, event);
}

static void decomp_install_memory_search_keys(int (*dispatch)(int, int)) {
    NSWindow *window = NSApp.keyWindow ?: NSApp.mainWindow ?: NSApp.windows.firstObject;
    if (!window || decomp_original_send_event) return;
    Class window_class = object_getClass(window);
    SEL selector = @selector(sendEvent:);
    Method method = class_getInstanceMethod(window_class, selector);
    decomp_original_send_event = (DecompWindowSendEvent)method_getImplementation(method);
    decomp_dispatch_memory_search_key = dispatch;
    decomp_workbench_window_number = window.windowNumber;
    class_replaceMethod(window_class, selector, (IMP)decomp_memory_search_send_event,
                        method_getTypeEncoding(method));
}

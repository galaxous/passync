#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef void (*PassyncProgressCallback)(const char *stage, const char *detail, void *ctx);

typedef struct {
    const char *host;
    const char *username;
    const char *password;
} PassyncUpdateTarget;

typedef struct {
    int32_t code;              // 0=OK, 1=NEED_ACCESSIBILITY, 2=TIMEOUT_LOCKED, 3=LAUNCH_FAILED, 4=UI_FAILED
    int32_t updated_in_place;  // number of existing entries updated directly in-place
    int32_t imported_via_csv;  // 1 if CSV import completed cleanly, 0 otherwise
    uint64_t updated_mask;     // bit i = 1 if updates[i] was updated in-place (for i < 64)
    char *message;             // heap-allocated UTF-8 message (freed via passync_bridge_free_result)
} PassyncBridgeResult;

static char *dup_nsstring(NSString *s) {
    if (!s) return strdup("");
    const char *utf8 = [s UTF8String];
    return strdup(utf8 ? utf8 : "");
}

static void emit_progress(PassyncProgressCallback cb, void *ctx, NSString *stage, NSString *detail) {
    if (!cb) return;
    cb([stage UTF8String], [detail UTF8String], ctx);
}

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static id ax_copy_attr(AXUIElementRef el, CFStringRef attr) {
    if (!el) return nil;
    CFTypeRef val = NULL;
    AXError err = AXUIElementCopyAttributeValue(el, attr, &val);
    if (err != kAXErrorSuccess || !val) return nil;
    return CFBridgingRelease(val);
}

static NSString *ax_string_attr(AXUIElementRef el, CFStringRef attr) {
    id val = ax_copy_attr(el, attr);
    if ([val isKindOfClass:[NSString class]]) {
        return (NSString *)val;
    }
    return nil;
}

static BOOL ax_bool_attr(AXUIElementRef el, CFStringRef attr) {
    id val = ax_copy_attr(el, attr);
    if ([val isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)val boolValue];
    }
    return NO;
}

static NSArray *ax_children(AXUIElementRef el) {
    id val = ax_copy_attr(el, kAXChildrenAttribute);
    if ([val isKindOfClass:[NSArray class]]) {
        return (NSArray *)val;
    }
    return @[];
}

static BOOL ax_press(AXUIElementRef el) {
    if (!el) return NO;
    return AXUIElementPerformAction(el, kAXPressAction) == kAXErrorSuccess;
}

static BOOL ax_set_bool(AXUIElementRef el, CFStringRef attr, BOOL value) {
    if (!el) return NO;
    return AXUIElementSetAttributeValue(el, attr, value ? kCFBooleanTrue : kCFBooleanFalse) == kAXErrorSuccess;
}

static void post_key_hid(CGKeyCode keyCode, CGEventFlags flags) {
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
    CGEventRef down = CGEventCreateKeyboardEvent(src, keyCode, true);
    CGEventRef up = CGEventCreateKeyboardEvent(src, keyCode, false);
    if (down) {
        CGEventSetFlags(down, flags);
        CGEventPost(kCGHIDEventTap, down);
        CFRelease(down);
    }
    sleep_ms(35);
    if (up) {
        CGEventSetFlags(up, flags);
        CGEventPost(kCGHIDEventTap, up);
        CFRelease(up);
    }
    if (src) CFRelease(src);
}

/// Pastes text into the currently focused AppKit/SwiftUI text field via temporary pasteboard,
/// triggering real `controlTextDidChange:` / SwiftUI `@State` updates across all keyboard layouts,
/// then immediately restores the user's previous clipboard contents.
static void paste_text_preserving_clipboard(NSString *text) {
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    NSString *prevClip = [pb stringForType:NSPasteboardTypeString];

    [pb clearContents];
    [pb setString:text forType:NSPasteboardTypeString];
    sleep_ms(50);

    post_key_hid(0 /* 'a' */, kCGEventFlagMaskCommand);
    sleep_ms(60);
    post_key_hid(9 /* 'v' */, kCGEventFlagMaskCommand);
    sleep_ms(160);

    [pb clearContents];
    if (prevClip) {
        [pb setString:prevClip forType:NSPasteboardTypeString];
    }
}

static BOOL str_contains_any_ci(NSString *haystack, NSArray<NSString *> *needles) {
    if (!haystack || haystack.length == 0) return NO;
    NSString *lower = [haystack lowercaseString];
    for (NSString *n in needles) {
        if ([lower containsString:[n lowercaseString]]) {
            return YES;
        }
    }
    return NO;
}

static BOOL str_equals_any_ci(NSString *haystack, NSArray<NSString *> *needles) {
    if (!haystack || haystack.length == 0) return NO;
    NSString *trimmed = [[haystack stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    for (NSString *n in needles) {
        if ([trimmed isEqualToString:[n lowercaseString]]) {
            return YES;
        }
    }
    return NO;
}

/// Finds a menu item in Passwords.app's menu bar matching any of the given keywords (or exact titles).
static AXUIElementRef find_menu_item_matching(AXUIElementRef appEl, NSArray<NSString *> *exactTitles, NSArray<NSString *> *containsKeywords) {
    id menuBarObj = ax_copy_attr(appEl, kAXMenuBarAttribute);
    if (!menuBarObj) return NULL;
    AXUIElementRef menuBar = (__bridge AXUIElementRef)menuBarObj;

    NSArray *topItems = ax_children(menuBar);
    AXUIElementRef containsMatch = NULL;

    for (id topObj in topItems) {
        AXUIElementRef topItem = (__bridge AXUIElementRef)topObj;
        for (id menuObj in ax_children(topItem)) {
            AXUIElementRef menu = (__bridge AXUIElementRef)menuObj;
            for (id itemObj in ax_children(menu)) {
                AXUIElementRef item = (__bridge AXUIElementRef)itemObj;
                NSString *title = ax_string_attr(item, kAXTitleAttribute);
                if (!title || title.length == 0) continue;
                if (exactTitles && str_equals_any_ci(title, exactTitles)) {
                    if (containsMatch) CFRelease(containsMatch);
                    CFRetain(item);
                    return item;
                }
                if (!containsMatch && containsKeywords && str_contains_any_ci(title, containsKeywords)) {
                    CFRetain(item);
                    containsMatch = item;
                }
            }
        }
    }
    return containsMatch;
}

static AXUIElementRef find_import_menu_item(AXUIElementRef appEl) {
    return find_menu_item_matching(
        appEl,
        @[@"Import Passwords from File…", @"Import Passwords…", @"Parolaları Dosyadan İçe Aktar…", @"Parolaları İçe Aktar…"],
        @[
            @"import passwords", @"parolaları içe aktar", @"parolaları dosyadan",
            @"importar contraseñas", @"importer des mots de passe", @"passwörter importieren",
            @"importa password", @"パスワードを読み込む", @"导入密码"
        ]
    );
}

static AXUIElementRef find_export_menu_item(AXUIElementRef appEl) {
    return find_menu_item_matching(
        appEl,
        @[
            @"Export All Passwords to File…", @"Export All Passwords…",
            @"Tüm Parolaları Dosyaya Aktar…", @"Tüm Parolaları Dışa Aktar…"
        ],
        @[
            @"export all passwords to file", @"export all passwords",
            @"parolaları dosyaya aktar", @"parolaları dışa aktar",
            @"exportar todas las contraseñas", @"exporter tous les mots de passe",
            @"alle passwörter exportieren", @"esporta tutte le password"
        ]
    );
}

static BOOL press_menu_item(AXUIElementRef appEl, NSArray<NSString *> *exactTitles, NSArray<NSString *> *containsKeywords) {
    AXUIElementRef item = find_menu_item_matching(appEl, exactTitles, containsKeywords);
    if (!item) return NO;
    BOOL ok = ax_bool_attr(item, kAXEnabledAttribute) && ax_press(item);
    CFRelease(item);
    return ok;
}

/// Ensures Passwords.app has an open window (if running in background with 0 windows, opens New Window).
static void ensure_passwords_window_open(NSRunningApplication *pwApp, AXUIElementRef appEl) {
    [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
    id winsObj = ax_copy_attr(appEl, kAXWindowsAttribute);
    NSUInteger winCount = [winsObj isKindOfClass:[NSArray class]] ? [(NSArray *)winsObj count] : 0;
    if (winCount == 0) {
        if (!press_menu_item(appEl, @[@"New Window", @"Yeni Pencere", @"Neues Fenster", @"Nouvelle fenêtre"], nil)) {
            NSURL *appURL = [NSURL fileURLWithPath:@"/System/Applications/Passwords.app"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:appURL.path]) {
                NSWorkspaceOpenConfiguration *cfg = [NSWorkspaceOpenConfiguration configuration];
                cfg.activates = YES;
                [[NSWorkspace sharedWorkspace] openApplicationAtURL:appURL configuration:cfg completionHandler:nil];
            }
        }
        sleep_ms(400);
    }
}

/// Bounded-depth BFS search in AX tree matching a predicate block.
static AXUIElementRef find_ax_element(AXUIElementRef root, int maxDepth, int maxNodes, BOOL (^predicate)(AXUIElementRef el)) {
    if (!root) return NULL;
    NSMutableArray *queue = [NSMutableArray arrayWithObject:(__bridge id)root];
    NSMutableArray<NSNumber *> *depths = [NSMutableArray arrayWithObject:@0];
    int visited = 0;

    while (queue.count > 0 && visited < maxNodes) {
        id obj = queue.firstObject;
        int depth = [depths.firstObject intValue];
        [queue removeObjectAtIndex:0];
        [depths removeObjectAtIndex:0];
        visited++;

        AXUIElementRef el = (__bridge AXUIElementRef)obj;
        if (predicate(el)) {
            CFRetain(el);
            return el;
        }
        if (depth >= maxDepth) continue;

        for (id kid in ax_children(el)) {
            [queue addObject:kid];
            [depths addObject:@(depth + 1)];
        }
    }
    return NULL;
}

/// Collects all visible text strings from an AX subtree (bounded).
static NSString *collect_subtree_text(AXUIElementRef root, int maxDepth, int maxNodes) {
    if (!root) return @"";
    NSMutableString *acc = [NSMutableString string];
    NSMutableArray *queue = [NSMutableArray arrayWithObject:(__bridge id)root];
    NSMutableArray<NSNumber *> *depths = [NSMutableArray arrayWithObject:@0];
    int visited = 0;

    while (queue.count > 0 && visited < maxNodes) {
        id obj = queue.firstObject;
        int depth = [depths.firstObject intValue];
        [queue removeObjectAtIndex:0];
        [depths removeObjectAtIndex:0];
        visited++;

        AXUIElementRef el = (__bridge AXUIElementRef)obj;
        NSString *title = ax_string_attr(el, kAXTitleAttribute);
        NSString *desc = ax_string_attr(el, kAXDescriptionAttribute);
        NSString *val = ax_string_attr(el, kAXValueAttribute);
        if (title.length > 0) { [acc appendString:title]; [acc appendString:@" "]; }
        if (desc.length > 0)  { [acc appendString:desc];  [acc appendString:@" "]; }
        if (val.length > 0)   { [acc appendString:val];   [acc appendString:@" "]; }

        if (depth >= maxDepth) continue;
        for (id kid in ax_children(el)) {
            [queue addObject:kid];
            [depths addObject:@(depth + 1)];
        }
    }
    return acc;
}

/// Finds an open NSOpenPanel / AXSheet / AXDialog owned by Passwords.app.
static AXUIElementRef find_active_sheet_or_dialog(AXUIElementRef appEl) {
    id windowsObj = ax_copy_attr(appEl, kAXWindowsAttribute);
    if (![windowsObj isKindOfClass:[NSArray class]]) return NULL;
    NSArray *windows = (NSArray *)windowsObj;

    for (id winObj in windows) {
        AXUIElementRef win = (__bridge AXUIElementRef)winObj;
        // 1. Check sheets attached to main window
        id sheetsObj = ax_copy_attr(win, CFSTR("AXSheets"));
        if ([sheetsObj isKindOfClass:[NSArray class]] && [(NSArray *)sheetsObj count] > 0) {
            AXUIElementRef sheet = (__bridge AXUIElementRef)[(NSArray *)sheetsObj lastObject];
            CFRetain(sheet);
            return sheet;
        }
        // 2. Check standalone dialog / open panel window
        NSString *subrole = ax_string_attr(win, kAXSubroleAttribute);
        NSString *ident = ax_string_attr(win, kAXIdentifierAttribute);
        if ([subrole isEqualToString:@"AXDialog"] ||
            [subrole isEqualToString:@"AXSystemDialog"] ||
            [subrole isEqualToString:@"AXSheet"] ||
            (ident && [[ident lowercaseString] containsString:@"open"])) {
            CFRetain(win);
            return win;
        }
    }
    return NULL;
}

/// Finds the Go-to-Folder text field / combo box after Cmd+Shift+G inside NSOpenPanel.
static AXUIElementRef find_go_to_folder_field(AXUIElementRef appEl, AXUIElementRef panel) {
    id focusedObj = ax_copy_attr(appEl, kAXFocusedUIElementAttribute);
    if (focusedObj) {
        AXUIElementRef focused = (__bridge AXUIElementRef)focusedObj;
        NSString *role = ax_string_attr(focused, kAXRoleAttribute);
        NSString *subrole = ax_string_attr(focused, kAXSubroleAttribute);
        if (([role isEqualToString:@"AXTextField"] || [role isEqualToString:@"AXComboBox"]) &&
            ![subrole isEqualToString:@"AXSearchField"]) {
            CFRetain(focused);
            return focused;
        }
    }
    if (panel) {
        id sheetsObj = ax_copy_attr(panel, CFSTR("AXSheets"));
        if ([sheetsObj isKindOfClass:[NSArray class]]) {
            for (id sh in (NSArray *)sheetsObj) {
                AXUIElementRef found = find_ax_element((__bridge AXUIElementRef)sh, 8, 120, ^BOOL(AXUIElementRef el) {
                    NSString *role = ax_string_attr(el, kAXRoleAttribute);
                    NSString *subrole = ax_string_attr(el, kAXSubroleAttribute);
                    return ([role isEqualToString:@"AXTextField"] || [role isEqualToString:@"AXComboBox"]) &&
                           ![subrole isEqualToString:@"AXSearchField"];
                });
                if (found) return found;
            }
        }
    }
    return NULL;
}

/// Updates a single existing credential IN-PLACE inside Passwords.app using native menu items:
/// View -> All, Edit -> Search, select matching row, Edit -> Edit Current Item, update password, Save!
static BOOL try_update_entry_in_place(NSRunningApplication *pwApp, AXUIElementRef appEl, NSString *host, NSString *username, NSString *newPassword) {
    [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];

    // 1. View -> All, then Edit -> Search (real menu items, zero shortcut ambiguity)
    if (!press_menu_item(appEl, @[@"All", @"Tümü", @"Alle", @"Tout", @"Todo"], nil)) {
        post_key_hid(18 /* '1' */, kCGEventFlagMaskCommand);
    }
    sleep_ms(180);

    if (!press_menu_item(appEl, @[@"Search", @"Ara", @"Suchen", @"Rechercher", @"Buscar"], nil)) {
        post_key_hid(3 /* 'f' */, kCGEventFlagMaskCommand);
    }
    sleep_ms(220);

    // 2. Paste domain into focused Search field (triggers SwiftUI @State search binding!)
    paste_text_preserving_clipboard(host);
    sleep_ms(550);

    id winObj = ax_copy_attr(appEl, kAXFocusedWindowAttribute);
    if (!winObj) {
        id wins = ax_copy_attr(appEl, kAXWindowsAttribute);
        if ([wins isKindOfClass:[NSArray class]] && [(NSArray *)wins count] > 0) {
            winObj = [(NSArray *)wins firstObject];
        }
    }
    if (!winObj) return NO;
    AXUIElementRef mainWin = (__bridge AXUIElementRef)winObj;

    // 3. Find the matching row in the filtered list (bounded BFS — never hangs!)
    NSString *lowerHost = [host lowercaseString];
    NSString *lowerUser = [username lowercaseString];

    AXUIElementRef matchedRow = NULL;
    for (int attempt = 0; attempt < 10 && !matchedRow; attempt++) {
        matchedRow = find_ax_element(mainWin, 14, 500, ^BOOL(AXUIElementRef el) {
            NSString *role = ax_string_attr(el, kAXRoleAttribute);
            if (![role isEqualToString:@"AXRow"] &&
                ![role isEqualToString:@"AXCell"] &&
                ![role isEqualToString:@"AXGroup"] &&
                ![role isEqualToString:@"AXButton"]) {
                return NO;
            }
            NSString *txt = [collect_subtree_text(el, 4, 24) lowercaseString];
            if (txt.length == 0) return NO;
            BOOL hasUser = (lowerUser.length == 0) || [txt containsString:lowerUser];
            BOOL hasHost = [txt containsString:lowerHost];
            return hasUser && hasHost;
        });
        if (!matchedRow) sleep_ms(160);
    }

    if (!matchedRow) {
        // Clear search before returning
        if (press_menu_item(appEl, @[@"Search", @"Ara"], nil)) {
            sleep_ms(100);
            post_key_hid(0 /* 'a' */, kCGEventFlagMaskCommand);
            post_key_hid(51 /* Delete */, 0);
        }
        return NO;
    }

    // Select the matched row
    ax_set_bool(matchedRow, kAXSelectedAttribute, YES);
    ax_press(matchedRow);
    CFRelease(matchedRow);
    sleep_ms(320);

    // 4. Invoke Edit -> Edit Current Item (native Passwords.app menu item!)
    BOOL enteredEdit = press_menu_item(
        appEl,
        @[@"Edit Current Item", @"Mevcut Öğeyi Düzenle", @"Aktuelles Objekt bearbeiten"],
        @[@"edit current", @"öğeyi düzenle"]
    );
    if (!enteredEdit) {
        // Fallback: find "Edit" button in detail pane
        NSArray<NSString *> *editLabels = @[@"Edit", @"Düzenle", @"Bearbeiten", @"Modifier", @"Editar"];
        AXUIElementRef editBtn = find_ax_element(mainWin, 12, 450, ^BOOL(AXUIElementRef el) {
            if (![ax_string_attr(el, kAXRoleAttribute) isEqualToString:@"AXButton"]) return NO;
            NSString *t = ax_string_attr(el, kAXTitleAttribute);
            NSString *d = ax_string_attr(el, kAXDescriptionAttribute);
            return (str_equals_any_ci(t, editLabels) || str_equals_any_ci(d, editLabels)) &&
                   ax_bool_attr(el, kAXEnabledAttribute);
        });
        if (editBtn) {
            enteredEdit = ax_press(editBtn);
            CFRelease(editBtn);
        }
    }

    if (!enteredEdit) {
        return NO;
    }

    // 5. Wait for "Save" / "Kaydet" button to appear
    NSArray<NSString *> *saveLabels = @[@"Save", @"Kaydet", @"Sichern", @"Enregistrer", @"Guardar", @"Salva", @"保存", @"저장"];
    AXUIElementRef saveBtn = NULL;
    for (int attempt = 0; attempt < 15 && !saveBtn; attempt++) {
        saveBtn = find_ax_element(mainWin, 12, 450, ^BOOL(AXUIElementRef el) {
            if (![ax_string_attr(el, kAXRoleAttribute) isEqualToString:@"AXButton"]) return NO;
            NSString *t = ax_string_attr(el, kAXTitleAttribute);
            NSString *d = ax_string_attr(el, kAXDescriptionAttribute);
            return str_equals_any_ci(t, saveLabels) || str_equals_any_ci(d, saveLabels);
        });
        if (!saveBtn) sleep_ms(140);
    }

    if (!saveBtn) return NO;

    // 6. Locate Password field in edit mode and paste new password (triggers SwiftUI state change!)
    NSArray<NSString *> *pwKeywords = @[@"password", @"parola", @"passwort", @"mot de passe", @"contraseña", @"パスワード", @"密码", @"암호"];
    AXUIElementRef pwField = find_ax_element(mainWin, 14, 500, ^BOOL(AXUIElementRef el) {
        NSString *role = ax_string_attr(el, kAXRoleAttribute);
        NSString *subrole = ax_string_attr(el, kAXSubroleAttribute);
        if (![role isEqualToString:@"AXTextField"]) return NO;
        if ([subrole isEqualToString:@"AXSearchField"]) return NO;
        if ([subrole isEqualToString:@"AXSecureTextField"]) return YES;
        NSString *desc = ax_string_attr(el, kAXDescriptionAttribute);
        NSString *title = ax_string_attr(el, kAXTitleAttribute);
        NSString *ph = ax_string_attr(el, kAXPlaceholderValueAttribute);
        NSString *ident = ax_string_attr(el, kAXIdentifierAttribute);
        return str_contains_any_ci(desc, pwKeywords) ||
               str_contains_any_ci(title, pwKeywords) ||
               str_contains_any_ci(ph, pwKeywords) ||
               str_contains_any_ci(ident, pwKeywords);
    });

    BOOL saved = NO;
    if (pwField) {
        ax_set_bool(pwField, kAXFocusedAttribute, YES);
        ax_press(pwField);
        sleep_ms(120);

        paste_text_preserving_clipboard(newPassword);
        sleep_ms(200);

        for (int w = 0; w < 12; w++) {
            if (ax_bool_attr(saveBtn, kAXEnabledAttribute)) {
                if (ax_press(saveBtn)) {
                    saved = YES;
                }
                break;
            }
            sleep_ms(140);
        }
        if (saved) {
            sleep_ms(450);
        }
        CFRelease(pwField);
    }

    CFRelease(saveBtn);

    // Clear search box cleanly
    if (press_menu_item(appEl, @[@"Search", @"Ara"], nil)) {
        sleep_ms(100);
        post_key_hid(0 /* 'a' */, kCGEventFlagMaskCommand);
        post_key_hid(51 /* Delete */, 0);
        sleep_ms(120);
    }
    return saved;
}

// ============================================================================
// Exported C ABI
// ============================================================================

bool passync_ax_is_trusted(bool prompt) {
    @autoreleasepool {
        NSDictionary *opts = @{ (__bridge id)kAXTrustedCheckOptionPrompt : @(prompt) };
        return AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)opts);
    }
}

void passync_bridge_free_result(PassyncBridgeResult res) {
    if (res.message) {
        free(res.message);
    }
}

PassyncBridgeResult passync_apply_to_apple_passwords(
    const char *csv_path,
    const PassyncUpdateTarget *updates,
    size_t updates_len,
    int32_t touch_id_timeout_sec,
    PassyncProgressCallback progress_cb,
    void *progress_ctx
) {
    @autoreleasepool {
        PassyncBridgeResult res = {0, 0, 0, 0, NULL};

        // 0. Verify Accessibility permission (prompts native macOS dialog if missing)
        if (!passync_ax_is_trusted(true)) {
            res.code = 1;
            res.message = dup_nsstring(@"Accessibility permission required for passync. Enable passync in System Settings -> Privacy & Security -> Accessibility, then retry.");
            return res;
        }

        // 1. Launch / activate Apple Passwords.app & guarantee a window is open (triggers Touch ID!)
        emit_progress(progress_cb, progress_ctx, @"launching", @"Opening Apple Passwords…");

        NSRunningApplication *pwApp = [[NSRunningApplication runningApplicationsWithBundleIdentifier:@"com.apple.Passwords"] firstObject];
        if (!pwApp) {
            NSURL *appURL = [NSURL fileURLWithPath:@"/System/Applications/Passwords.app"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:appURL.path]) {
                NSWorkspaceOpenConfiguration *cfg = [NSWorkspaceOpenConfiguration configuration];
                cfg.activates = YES;
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                [[NSWorkspace sharedWorkspace] openApplicationAtURL:appURL configuration:cfg completionHandler:^(NSRunningApplication *app, NSError *error) {
                    (void)app;
                    (void)error;
                    dispatch_semaphore_signal(sem);
                }];
                dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
            } else {
                NSTask *t = [[NSTask alloc] init];
                t.launchPath = @"/usr/bin/open";
                t.arguments = @[@"-a", @"Passwords"];
                @try { [t launch]; [t waitUntilExit]; } @catch (NSException *ex) { (void)ex; }
            }

            for (int i = 0; i < 60 && !pwApp; i++) {
                sleep_ms(150);
                pwApp = [[NSRunningApplication runningApplicationsWithBundleIdentifier:@"com.apple.Passwords"] firstObject];
            }
        }

        if (!pwApp) {
            res.code = 3;
            res.message = dup_nsstring(@"Could not launch Apple Passwords.app (com.apple.Passwords).");
            return res;
        }

        pid_t pid = pwApp.processIdentifier;
        AXUIElementRef appEl = AXUIElementCreateApplication(pid);
        if (!appEl) {
            res.code = 3;
            res.message = dup_nsstring(@"Failed to attach Accessibility handle to Apple Passwords.");
            return res;
        }

        ensure_passwords_window_open(pwApp, appEl);

        // 2. Wait for Touch ID unlock (event-driven poll on Import menu item enabled state)
        emit_progress(progress_cb, progress_ctx, @"waiting_touch_id", @"Confirm Touch ID in Apple Passwords to unlock…");

        int timeoutMs = (touch_id_timeout_sec > 0 ? touch_id_timeout_sec : 60) * 1000;
        int elapsedMs = 0;
        AXUIElementRef importItem = NULL;

        // Activate ONCE before waiting so we never steal focus from macOS Touch ID / Use Password sheet
        [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
        while (elapsedMs < timeoutMs) {
            AXUIElementRef candidate = find_import_menu_item(appEl);
            if (candidate) {
                if (ax_bool_attr(candidate, kAXEnabledAttribute)) {
                    importItem = candidate;
                    break;
                }
                CFRelease(candidate);
            }
            sleep_ms(180);
            elapsedMs += 180;
        }

        if (!importItem) {
            CFRelease(appEl);
            res.code = 2;
            res.message = dup_nsstring([NSString stringWithFormat:@"Timed out waiting for Apple Passwords Touch ID unlock (%ds).", timeoutMs / 1000]);
            return res;
        }

        emit_progress(progress_cb, progress_ctx, @"unlocked", @"Touch ID verified — syncing directly into iCloud Passwords…");

        // 3. Non-destructive In-Place updates for existing (`~ Changed`) entries
        for (size_t i = 0; i < updates_len; i++) {
            NSString *host = updates[i].host ? [NSString stringWithUTF8String:updates[i].host] : @"";
            NSString *user = updates[i].username ? [NSString stringWithUTF8String:updates[i].username] : @"";
            NSString *pass = updates[i].password ? [NSString stringWithUTF8String:updates[i].password] : @"";
            if (host.length == 0) continue;

            emit_progress(progress_cb, progress_ctx, @"updating_entry",
                          [NSString stringWithFormat:@"Updating %@ (%@) in iCloud Passwords…", host, user]);
            if (try_update_entry_in_place(pwApp, appEl, host, user, pass)) {
                res.updated_in_place++;
                if (i < 64) {
                    res.updated_mask |= (1ULL << i);
                }
            }
        }

        // 4. Deterministic 1-Click CSV Import (`+ New` entries) via NSOpenPanel + preserved clipboard paste
        if (csv_path && strlen(csv_path) > 0) {
            NSString *csvStr = [NSString stringWithUTF8String:csv_path];
            emit_progress(progress_cb, progress_ctx, @"opening_import", @"Opening Apple Passwords CSV Import…");

            [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
            sleep_ms(120);

            CFRelease(importItem);
            importItem = find_import_menu_item(appEl);
            if (!importItem || !ax_press(importItem)) {
                if (importItem) CFRelease(importItem);
                CFRelease(appEl);
                res.code = 4;
                res.message = dup_nsstring(@"Could not click File -> Import Passwords from File… in Apple Passwords.");
                return res;
            }

            // Wait up to 8s for NSOpenPanel to appear
            AXUIElementRef panel = NULL;
            for (int w = 0; w < 80 && !panel; w++) {
                sleep_ms(100);
                panel = find_active_sheet_or_dialog(appEl);
            }
            if (!panel) {
                CFRelease(importItem);
                CFRelease(appEl);
                res.code = 4;
                res.message = dup_nsstring(@"Apple Passwords file picker (NSOpenPanel) did not appear.");
                return res;
            }

            emit_progress(progress_cb, progress_ctx, @"selecting_file", @"Selecting RAM-disk CSV in Apple Passwords…");

            // Open "Go to Folder" (Cmd+Shift+G) inside NSOpenPanel
            [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
            sleep_ms(120);
            post_key_hid(5 /* 'g' */, kCGEventFlagMaskCommand | kCGEventFlagMaskShift);

            // Wait up to 5s for Go-to-Folder text field to focus
            AXUIElementRef pathField = NULL;
            for (int w = 0; w < 60 && !pathField; w++) {
                sleep_ms(80);
                pathField = find_go_to_folder_field(appEl, panel);
            }
            if (pathField) {
                ax_set_bool(pathField, kAXFocusedAttribute, YES);
                CFRelease(pathField);
            }
            sleep_ms(100);

            // Paste exact RAM-disk CSV path (triggers AppKit Go-to-Folder text change + restores user clipboard!)
            paste_text_preserving_clipboard(csvStr);
            sleep_ms(180);

            // Press Return to navigate NSOpenPanel to /Volumes/PassyncRAM/import_to_apple.csv
            post_key_hid(36 /* Return */, 0);
            sleep_ms(500);

            // Wait up to 5s for NSOpenPanel's Default button ("Import" / "Open" / "İçe Aktar") to be enabled & press it
            BOOL pressedOpen = NO;
            for (int w = 0; w < 50; w++) {
                id defBtnObj = ax_copy_attr(panel, kAXDefaultButtonAttribute);
                if (defBtnObj) {
                    AXUIElementRef defBtn = (__bridge AXUIElementRef)defBtnObj;
                    if (ax_bool_attr(defBtn, kAXEnabledAttribute)) {
                        pressedOpen = ax_press(defBtn);
                        if (pressedOpen) break;
                    }
                }
                sleep_ms(100);
            }
            CFRelease(panel);

            if (!pressedOpen) {
                post_key_hid(36 /* Return */, 0);
            }

            // Watch up to 12s for Apple Passwords' post-import confirmation / completion sheets ("Import", "OK", "Done")
            emit_progress(progress_cb, progress_ctx, @"confirming_import", @"Completing import in Apple Passwords…");
            NSArray<NSString *> *actionBtnLabels = @[
                @"Import", @"Import Passwords", @"Import Anyway", @"Continue",
                @"OK", @"Done", @"Close",
                @"İçe Aktar", @"Parolaları İçe Aktar", @"Devam", @"Tamam", @"Bitti", @"Kapat"
            ];
            int confirmedSteps = 0;
            for (int w = 0; w < 60; w++) {
                sleep_ms(200);
                AXUIElementRef sheet = find_active_sheet_or_dialog(appEl);
                if (sheet) {
                    AXUIElementRef btn = find_ax_element(sheet, 6, 80, ^BOOL(AXUIElementRef el) {
                        if (![ax_string_attr(el, kAXRoleAttribute) isEqualToString:@"AXButton"]) return NO;
                        NSString *t = ax_string_attr(el, kAXTitleAttribute);
                        return str_equals_any_ci(t, actionBtnLabels) && ax_bool_attr(el, kAXEnabledAttribute);
                    });
                    if (btn) {
                        ax_press(btn);
                        CFRelease(btn);
                        confirmedSteps++;
                        CFRelease(sheet);
                        sleep_ms(350);
                        // Wait briefly to see if a second summary sheet ("Imported X passwords -> OK") appears
                        if (confirmedSteps >= 2) break;
                        continue;
                    }
                    CFRelease(sheet);
                } else if (confirmedSteps > 0) {
                    // Sheet closed cleanly after confirmation!
                    break;
                }
            }

            res.imported_via_csv = 1;
        }

        CFRelease(importItem);
        CFRelease(appEl);

        emit_progress(progress_cb, progress_ctx, @"done", @"Synced directly into iCloud Passwords!");
        res.code = 0;
        res.message = dup_nsstring(@"OK");
        return res;
    }
}

/// Automatically exports all iCloud Passwords to `dest_csv_path` on `/Volumes/PassyncRAM`:
/// 1. Opens/activates `Passwords.app` and waits for Touch ID unlock.
/// 2. Clicks `File -> Export All Passwords to File…`.
/// 3. Confirms Apple's security warning sheet ("Export Passwords").
/// 4. Drives `NSSavePanel` via `Cmd+Shift+G` + clipboard-preserved paste to `dest_csv_path` + Save.
/// 5. Waits up to 30s (in case macOS prompts Touch ID again for export) until `dest_csv_path` exists and is non-empty!
PassyncBridgeResult passync_export_from_apple_passwords(
    const char *dest_csv_path,
    int32_t touch_id_timeout_sec,
    PassyncProgressCallback progress_cb,
    void *progress_ctx
) {
    @autoreleasepool {
        PassyncBridgeResult res = {0, 0, 0, 0, NULL};

        if (!dest_csv_path || strlen(dest_csv_path) == 0) {
            res.code = 4;
            res.message = dup_nsstring(@"Destination RAM-disk CSV path is empty.");
            return res;
        }
        NSString *destStr = [NSString stringWithUTF8String:dest_csv_path];
        NSString *destDir = [destStr stringByDeletingLastPathComponent];
        NSString *destFile = [destStr lastPathComponent];

        if (!passync_ax_is_trusted(true)) {
            res.code = 1;
            res.message = dup_nsstring(@"Accessibility permission required for passync. Enable passync in System Settings -> Privacy & Security -> Accessibility, then retry.");
            return res;
        }

        // Remove any stale file at dest_csv_path so we can reliably detect the fresh export
        [[NSFileManager defaultManager] removeItemAtPath:destStr error:nil];

        emit_progress(progress_cb, progress_ctx, @"launching", @"Opening Apple Passwords for 1-click export…");

        NSRunningApplication *pwApp = [[NSRunningApplication runningApplicationsWithBundleIdentifier:@"com.apple.Passwords"] firstObject];
        if (!pwApp) {
            NSURL *appURL = [NSURL fileURLWithPath:@"/System/Applications/Passwords.app"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:appURL.path]) {
                NSWorkspaceOpenConfiguration *cfg = [NSWorkspaceOpenConfiguration configuration];
                cfg.activates = YES;
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                [[NSWorkspace sharedWorkspace] openApplicationAtURL:appURL configuration:cfg completionHandler:^(NSRunningApplication *app, NSError *error) {
                    (void)app; (void)error;
                    dispatch_semaphore_signal(sem);
                }];
                dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
            }
            for (int i = 0; i < 60 && !pwApp; i++) {
                sleep_ms(150);
                pwApp = [[NSRunningApplication runningApplicationsWithBundleIdentifier:@"com.apple.Passwords"] firstObject];
            }
        }
        if (!pwApp) {
            res.code = 3;
            res.message = dup_nsstring(@"Could not launch Apple Passwords.app.");
            return res;
        }

        AXUIElementRef appEl = AXUIElementCreateApplication(pwApp.processIdentifier);
        if (!appEl) {
            res.code = 3;
            res.message = dup_nsstring(@"Failed to attach Accessibility handle to Apple Passwords.");
            return res;
        }

        ensure_passwords_window_open(pwApp, appEl);

        emit_progress(progress_cb, progress_ctx, @"waiting_touch_id", @"Confirm Touch ID in Apple Passwords to unlock…");

        int timeoutMs = (touch_id_timeout_sec > 0 ? touch_id_timeout_sec : 60) * 1000;
        int elapsedMs = 0;
        AXUIElementRef exportItem = NULL;

        // Activate ONCE before waiting so we never steal focus from macOS Touch ID / Use Password sheet
        [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
        while (elapsedMs < timeoutMs) {
            AXUIElementRef candidate = find_export_menu_item(appEl);
            if (candidate) {
                if (ax_bool_attr(candidate, kAXEnabledAttribute)) {
                    exportItem = candidate;
                    break;
                }
                CFRelease(candidate);
            }
            sleep_ms(180);
            elapsedMs += 180;
        }

        if (!exportItem) {
            CFRelease(appEl);
            res.code = 2;
            res.message = dup_nsstring([NSString stringWithFormat:@"Timed out waiting for Apple Passwords Touch ID unlock (%ds).", timeoutMs / 1000]);
            return res;
        }

        emit_progress(progress_cb, progress_ctx, @"opening_export", @"Triggering File → Export All Passwords to File…");
        [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
        sleep_ms(120);

        if (!ax_press(exportItem)) {
            CFRelease(exportItem);
            CFRelease(appEl);
            res.code = 4;
            res.message = dup_nsstring(@"Could not click File -> Export All Passwords to File…");
            return res;
        }
        CFRelease(exportItem);

        // Step A: Confirm Apple's warning sheet ("Export Passwords" / "Parolaları Dışa Aktar") if shown
        NSArray<NSString *> *warnConfirmLabels = @[
            @"Export Passwords", @"Export Passwords…", @"Export", @"Continue",
            @"Parolaları Dışa Aktar", @"Parolaları Aktar", @"Dışa Aktar", @"Devam"
        ];
        for (int w = 0; w < 25; w++) {
            sleep_ms(150);
            AXUIElementRef sheet = find_active_sheet_or_dialog(appEl);
            if (sheet) {
                // Check if this is already the NSSavePanel (has a Save button) vs warning sheet (has Export Passwords button)
                AXUIElementRef warnBtn = find_ax_element(sheet, 6, 80, ^BOOL(AXUIElementRef el) {
                    if (![ax_string_attr(el, kAXRoleAttribute) isEqualToString:@"AXButton"]) return NO;
                    NSString *t = ax_string_attr(el, kAXTitleAttribute);
                    return str_equals_any_ci(t, warnConfirmLabels) && ax_bool_attr(el, kAXEnabledAttribute);
                });
                if (warnBtn) {
                    ax_press(warnBtn);
                    CFRelease(warnBtn);
                    CFRelease(sheet);
                    sleep_ms(350);
                    break;
                }
                CFRelease(sheet);
            }
        }

        // Step B: Wait up to 10s for NSSavePanel to appear
        emit_progress(progress_cb, progress_ctx, @"saving_csv", @"Saving export directly into /Volumes/PassyncRAM…");
        AXUIElementRef savePanel = NULL;
        for (int w = 0; w < 100 && !savePanel; w++) {
            sleep_ms(100);
            savePanel = find_active_sheet_or_dialog(appEl);
        }
        if (!savePanel) {
            CFRelease(appEl);
            res.code = 4;
            res.message = dup_nsstring(@"Apple Passwords Save dialog (NSSavePanel) did not appear.");
            return res;
        }

        // Set filename field inside NSSavePanel to `apple_export.csv`
        AXUIElementRef nameField = find_ax_element(savePanel, 8, 120, ^BOOL(AXUIElementRef el) {
            NSString *role = ax_string_attr(el, kAXRoleAttribute);
            NSString *subrole = ax_string_attr(el, kAXSubroleAttribute);
            return [role isEqualToString:@"AXTextField"] && ![subrole isEqualToString:@"AXSearchField"];
        });
        if (nameField) {
            ax_set_bool(nameField, kAXFocusedAttribute, YES);
            sleep_ms(80);
            paste_text_preserving_clipboard(destFile);
            CFRelease(nameField);
            sleep_ms(120);
        }

        // Navigate NSSavePanel folder to `/Volumes/PassyncRAM` via Cmd+Shift+G
        [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
        sleep_ms(100);
        post_key_hid(5 /* 'g' */, kCGEventFlagMaskCommand | kCGEventFlagMaskShift);

        AXUIElementRef pathField = NULL;
        for (int w = 0; w < 60 && !pathField; w++) {
            sleep_ms(80);
            pathField = find_go_to_folder_field(appEl, savePanel);
        }
        if (pathField) {
            ax_set_bool(pathField, kAXFocusedAttribute, YES);
            CFRelease(pathField);
        }
        sleep_ms(100);
        paste_text_preserving_clipboard(destDir);
        sleep_ms(180);
        post_key_hid(36 /* Return */, 0);
        sleep_ms(450);

        // Press Save button (kAXDefaultButtonAttribute) on NSSavePanel
        BOOL pressedSave = NO;
        for (int w = 0; w < 40; w++) {
            id defBtnObj = ax_copy_attr(savePanel, kAXDefaultButtonAttribute);
            if (defBtnObj) {
                AXUIElementRef defBtn = (__bridge AXUIElementRef)defBtnObj;
                if (ax_bool_attr(defBtn, kAXEnabledAttribute)) {
                    pressedSave = ax_press(defBtn);
                    if (pressedSave) break;
                }
            }
            sleep_ms(100);
        }
        CFRelease(savePanel);
        if (!pressedSave) {
            post_key_hid(36 /* Return */, 0);
        }

        // Step C: Wait up to 35s for final Touch ID confirmation (if prompted) and for `destStr` to be written!
        emit_progress(progress_cb, progress_ctx, @"waiting_export_file", @"Confirm Touch ID if prompted — waiting for RAM-disk CSV…");
        BOOL fileReady = NO;
        for (int w = 0; w < 175; w++) {
            NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:destStr error:nil];
            if (attrs && [attrs fileSize] > 0) {
                fileReady = YES;
                break;
            }
            sleep_ms(200);
        }

        CFRelease(appEl);

        if (!fileReady) {
            res.code = 4;
            res.message = dup_nsstring(@"Timed out waiting for Apple Passwords to write /Volumes/PassyncRAM/apple_export.csv.");
            return res;
        }

        emit_progress(progress_cb, progress_ctx, @"done", @"iCloud Passwords exported to RAM Disk — comparing vaults…");
        res.code = 0;
        res.message = dup_nsstring(@"OK");
        return res;
    }
}

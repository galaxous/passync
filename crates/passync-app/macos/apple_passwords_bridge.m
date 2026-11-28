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
    int32_t imported_via_csv;  // 1 if CSV import was driven, 0 otherwise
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

static BOOL ax_set_string(AXUIElementRef el, CFStringRef attr, NSString *value) {
    if (!el || !value) return NO;
    return AXUIElementSetAttributeValue(el, attr, (__bridge CFTypeRef)value) == kAXErrorSuccess;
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

/// Scans Passwords.app's menu bar for the "Import Passwords from File..." menu item (locale-aware).
static AXUIElementRef find_import_menu_item(AXUIElementRef appEl) {
    id menuBarObj = ax_copy_attr(appEl, kAXMenuBarAttribute);
    if (!menuBarObj) return NULL;
    AXUIElementRef menuBar = (__bridge AXUIElementRef)menuBarObj;

    NSArray<NSString *> *importKeywords = @[
        @"import passwords",
        @"parolaları içe aktar",
        @"parolaları aktar",
        @"importar contraseñas",
        @"importer des mots de passe",
        @"passwörter importieren",
        @"importa password",
        @"パスワードを読み込む",
        @"导入密码",
        @"匯入密碼",
        @"암호 가져오기",
        @"импорт паролей",
        @"importar senhas",
        @"wachtwoorden importeren",
        @"importera lösenord"
    ];
    NSArray<NSString *> *fallbackKeywords = @[@"import", @"içe aktar"];

    NSArray *topItems = ax_children(menuBar);
    AXUIElementRef fallbackMatch = NULL;

    for (id topObj in topItems) {
        AXUIElementRef topItem = (__bridge AXUIElementRef)topObj;
        NSArray *subMenus = ax_children(topItem);
        for (id menuObj in subMenus) {
            AXUIElementRef menu = (__bridge AXUIElementRef)menuObj;
            NSArray *items = ax_children(menu);
            for (id itemObj in items) {
                AXUIElementRef item = (__bridge AXUIElementRef)itemObj;
                NSString *title = ax_string_attr(item, kAXTitleAttribute);
                if (!title) continue;
                if (str_contains_any_ci(title, importKeywords)) {
                    if (fallbackMatch) CFRelease(fallbackMatch);
                    CFRetain(item);
                    return item;
                }
                if (!fallbackMatch && str_contains_any_ci(title, fallbackKeywords)) {
                    CFRetain(item);
                    fallbackMatch = item;
                }
            }
        }
    }
    return fallbackMatch;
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

        NSArray *kids = ax_children(el);
        for (id kid in kids) {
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
static AXUIElementRef find_open_panel(AXUIElementRef appEl) {
    id windowsObj = ax_copy_attr(appEl, kAXWindowsAttribute);
    if (![windowsObj isKindOfClass:[NSArray class]]) return NULL;
    NSArray *windows = (NSArray *)windowsObj;

    for (id winObj in windows) {
        AXUIElementRef win = (__bridge AXUIElementRef)winObj;
        // 1. Check sheets attached to main window
        id sheetsObj = ax_copy_attr(win, CFSTR("AXSheets"));
        if ([sheetsObj isKindOfClass:[NSArray class]]) {
            for (id sheetObj in (NSArray *)sheetsObj) {
                AXUIElementRef sheet = (__bridge AXUIElementRef)sheetObj;
                id defBtn = ax_copy_attr(sheet, kAXDefaultButtonAttribute);
                if (defBtn) {
                    CFRetain(sheet);
                    return sheet;
                }
            }
        }
        // 2. Check standalone NSOpenPanel window (subrole AXDialog or identifier open-panel)
        NSString *subrole = ax_string_attr(win, kAXSubroleAttribute);
        NSString *ident = ax_string_attr(win, kAXIdentifierAttribute);
        if ([subrole isEqualToString:@"AXDialog"] ||
            [subrole isEqualToString:@"AXSystemDialog"] ||
            (ident && [[ident lowercaseString] containsString:@"open"])) {
            id defBtn = ax_copy_attr(win, kAXDefaultButtonAttribute);
            if (defBtn) {
                CFRetain(win);
                return win;
            }
        }
    }
    return NULL;
}

/// Finds the Go-to-Folder text field / combo box inside an open panel (or its nested sheet/popover).
static AXUIElementRef find_go_to_folder_field(AXUIElementRef appEl, AXUIElementRef panel) {
    // Check focused UI element first — macOS automatically focuses the Go to Folder path field!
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

    // Also search sheets of panel or children of panel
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

/// Attempts to update a single existing credential IN-PLACE inside Passwords.app (zero destructive delete).
static BOOL try_update_entry_in_place(AXUIElementRef appEl, pid_t pid, NSString *host, NSString *username, NSString *newPassword) {
    id winObj = ax_copy_attr(appEl, kAXFocusedWindowAttribute);
    if (!winObj) {
        id wins = ax_copy_attr(appEl, kAXWindowsAttribute);
        if ([wins isKindOfClass:[NSArray class]] && [(NSArray *)wins count] > 0) {
            winObj = [(NSArray *)wins firstObject];
        }
    }
    if (!winObj) return NO;
    AXUIElementRef mainWin = (__bridge AXUIElementRef)winObj;

    // 1. Cmd+1 ("All") then Cmd+F (focus Search)
    post_key_hid(18 /* '1' */, kCGEventFlagMaskCommand);
    sleep_ms(180);
    post_key_hid(3 /* 'f' */, kCGEventFlagMaskCommand);
    sleep_ms(220);

    // 2. Locate Search field and set value directly (no clipboard!)
    AXUIElementRef searchField = find_ax_element(mainWin, 10, 250, ^BOOL(AXUIElementRef el) {
        NSString *subrole = ax_string_attr(el, kAXSubroleAttribute);
        if ([subrole isEqualToString:@"AXSearchField"]) return YES;
        NSString *role = ax_string_attr(el, kAXRoleAttribute);
        if ([role isEqualToString:@"AXTextField"] && ax_bool_attr(el, kAXFocusedAttribute)) return YES;
        return NO;
    });
    if (!searchField) return NO;

    ax_set_string(searchField, kAXValueAttribute, host);
    // Trigger search filter update if needed
    sleep_ms(550);

    // 3. Find the matching row inside AXOutline / AXTable / AXList (bounded — never entire contents!)
    NSString *lowerHost = [host lowercaseString];
    NSString *lowerUser = [username lowercaseString];

    AXUIElementRef matchedRow = NULL;
    for (int attempt = 0; attempt < 10 && !matchedRow; attempt++) {
        matchedRow = find_ax_element(mainWin, 12, 450, ^BOOL(AXUIElementRef el) {
            NSString *role = ax_string_attr(el, kAXRoleAttribute);
            if (![role isEqualToString:@"AXRow"] &&
                ![role isEqualToString:@"AXCell"] &&
                ![role isEqualToString:@"AXGroup"]) {
                return NO;
            }
            NSString *txt = [collect_subtree_text(el, 4, 24) lowercaseString];
            if (txt.length == 0) return NO;
            BOOL hasUser = (lowerUser.length == 0) || [txt containsString:lowerUser];
            BOOL hasHost = [txt containsString:lowerHost];
            return hasUser && hasHost;
        });
        if (!matchedRow) sleep_ms(180);
    }

    if (!matchedRow) {
        ax_set_string(searchField, kAXValueAttribute, @"");
        CFRelease(searchField);
        return NO;
    }

    // Select the row
    ax_set_bool(matchedRow, kAXSelectedAttribute, YES);
    ax_press(matchedRow);
    CFRelease(matchedRow);
    sleep_ms(350);

    // 4. Find & press "Edit" / "Düzenle" button in detail pane
    NSArray<NSString *> *editLabels = @[@"Edit", @"Düzenle", @"Bearbeiten", @"Modifier", @"Editar", @"Modifica", @"編集", @"编辑", @"편집"];
    AXUIElementRef editBtn = NULL;
    for (int attempt = 0; attempt < 12 && !editBtn; attempt++) {
        editBtn = find_ax_element(mainWin, 12, 450, ^BOOL(AXUIElementRef el) {
            NSString *role = ax_string_attr(el, kAXRoleAttribute);
            if (![role isEqualToString:@"AXButton"]) return NO;
            NSString *title = ax_string_attr(el, kAXTitleAttribute);
            NSString *desc = ax_string_attr(el, kAXDescriptionAttribute);
            return (str_equals_any_ci(title, editLabels) || str_equals_any_ci(desc, editLabels)) &&
                   ax_bool_attr(el, kAXEnabledAttribute);
        });
        if (!editBtn) sleep_ms(150);
    }

    if (!editBtn) {
        ax_set_string(searchField, kAXValueAttribute, @"");
        CFRelease(searchField);
        return NO;
    }

    ax_press(editBtn);
    CFRelease(editBtn);

    // 5. Wait for "Save" / "Kaydet" button to appear
    NSArray<NSString *> *saveLabels = @[@"Save", @"Kaydet", @"Sichern", @"Enregistrer", @"Guardar", @"Salva", @"保存", @"저장"];
    AXUIElementRef saveBtn = NULL;
    for (int attempt = 0; attempt < 14 && !saveBtn; attempt++) {
        saveBtn = find_ax_element(mainWin, 12, 450, ^BOOL(AXUIElementRef el) {
            NSString *role = ax_string_attr(el, kAXRoleAttribute);
            if (![role isEqualToString:@"AXButton"]) return NO;
            NSString *title = ax_string_attr(el, kAXTitleAttribute);
            NSString *desc = ax_string_attr(el, kAXDescriptionAttribute);
            return str_equals_any_ci(title, saveLabels) || str_equals_any_ci(desc, saveLabels);
        });
        if (!saveBtn) sleep_ms(150);
    }

    if (!saveBtn) {
        ax_set_string(searchField, kAXValueAttribute, @"");
        CFRelease(searchField);
        return NO;
    }

    // 6. Locate Password field in edit mode
    NSArray<NSString *> *pwKeywords = @[@"password", @"parola", @"passwort", @"mot de passe", @"contraseña", @"パスワード", @"密码", @"암호"];
    AXUIElementRef pwField = find_ax_element(mainWin, 12, 500, ^BOOL(AXUIElementRef el) {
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

        BOOL setOk = ax_set_string(pwField, kAXValueAttribute, newPassword);
        sleep_ms(180);

        // If SwiftUI/Catalyst did not enable Save via AXValue set, fallback to temporary pasteboard + restore
        if (!setOk || !ax_bool_attr(saveBtn, kAXEnabledAttribute)) {
            NSPasteboard *pb = [NSPasteboard generalPasteboard];
            NSString *prevClip = [pb stringForType:NSPasteboardTypeString];
            [pb clearContents];
            [pb setString:newPassword forType:NSPasteboardTypeString];

            post_key_hid(0 /* 'a' */, kCGEventFlagMaskCommand);
            sleep_ms(80);
            post_key_hid(9 /* 'v' */, kCGEventFlagMaskCommand);
            sleep_ms(220);

            [pb clearContents];
            if (prevClip) {
                [pb setString:prevClip forType:NSPasteboardTypeString];
            }
        }

        // Wait up to 1.5s for Save button to become enabled, then press Save
        for (int w = 0; w < 10; w++) {
            if (ax_bool_attr(saveBtn, kAXEnabledAttribute)) {
                if (ax_press(saveBtn)) {
                    saved = YES;
                }
                break;
            }
            sleep_ms(150);
        }

        if (saved) {
            sleep_ms(450);
        }
        CFRelease(pwField);
    }

    CFRelease(saveBtn);
    ax_set_string(searchField, kAXValueAttribute, @"");
    CFRelease(searchField);
    (void)pid;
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

        // 0. Check Accessibility permission first (prompts native macOS dialog if missing)
        if (!passync_ax_is_trusted(true)) {
            res.code = 1;
            res.message = dup_nsstring(@"Accessibility permission required for passync. Enable passync in System Settings -> Privacy & Security -> Accessibility, then retry.");
            return res;
        }

        // 1. Launch / activate Apple Passwords.app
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

        [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
        pid_t pid = pwApp.processIdentifier;
        AXUIElementRef appEl = AXUIElementCreateApplication(pid);
        if (!appEl) {
            res.code = 3;
            res.message = dup_nsstring(@"Failed to attach Accessibility handle to Apple Passwords.");
            return res;
        }

        // 2. Wait for Touch ID unlock (event-driven poll on Import menu item enabled state)
        emit_progress(progress_cb, progress_ctx, @"waiting_touch_id", @"Confirm Touch ID in Apple Passwords to unlock…");

        int timeoutMs = (touch_id_timeout_sec > 0 ? touch_id_timeout_sec : 60) * 1000;
        int elapsedMs = 0;
        AXUIElementRef importItem = NULL;

        while (elapsedMs < timeoutMs) {
            [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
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

        emit_progress(progress_cb, progress_ctx, @"unlocked", @"Touch ID verified — syncing into iCloud Passwords…");

        // 3. Non-destructive in-place updates for existing entries (if requested)
        for (size_t i = 0; i < updates_len; i++) {
            NSString *host = updates[i].host ? [NSString stringWithUTF8String:updates[i].host] : @"";
            NSString *user = updates[i].username ? [NSString stringWithUTF8String:updates[i].username] : @"";
            NSString *pass = updates[i].password ? [NSString stringWithUTF8String:updates[i].password] : @"";
            if (host.length == 0) continue;

            emit_progress(progress_cb, progress_ctx, @"updating_entry",
                          [NSString stringWithFormat:@"Updating %@ (%@) in iCloud Passwords…", host, user]);
            [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
            if (try_update_entry_in_place(appEl, pid, host, user, pass)) {
                res.updated_in_place++;
                if (i < 64) {
                    res.updated_mask |= (1ULL << i);
                }
            }
        }

        // 4. Deterministic CSV Import via NSOpenPanel (when csv_path is provided)
        if (csv_path && strlen(csv_path) > 0) {
            NSString *csvStr = [NSString stringWithUTF8String:csv_path];
            emit_progress(progress_cb, progress_ctx, @"opening_import", @"Opening Apple Passwords CSV Import dialog…");

            [pwApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
            sleep_ms(120);

            // Re-fetch import menu item in case UI refreshed after in-place edits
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
                panel = find_open_panel(appEl);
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

            // Wait up to 5s for Go-to-Folder text field
            AXUIElementRef pathField = NULL;
            for (int w = 0; w < 60 && !pathField; w++) {
                sleep_ms(80);
                pathField = find_go_to_folder_field(appEl, panel);
            }
            if (!pathField) {
                CFRelease(panel);
                CFRelease(importItem);
                CFRelease(appEl);
                res.code = 4;
                res.message = dup_nsstring(@"Go-to-Folder path field did not appear inside Apple Passwords file picker.");
                return res;
            }

            // Set exact RAM-disk CSV path directly via AXValue (zero clipboard clobber, any keyboard layout!)
            if (!ax_set_string(pathField, kAXValueAttribute, csvStr)) {
                // Safe fallback: temporary pasteboard + immediate restore
                NSPasteboard *pb = [NSPasteboard generalPasteboard];
                NSString *prevClip = [pb stringForType:NSPasteboardTypeString];
                [pb clearContents];
                [pb setString:csvStr forType:NSPasteboardTypeString];
                post_key_hid(9 /* 'v' */, kCGEventFlagMaskCommand);
                sleep_ms(150);
                [pb clearContents];
                if (prevClip) [pb setString:prevClip forType:NSPasteboardTypeString];
            }
            CFRelease(pathField);
            sleep_ms(180);

            // Press Return to navigate NSOpenPanel to /Volumes/PassyncRAM/import_to_apple.csv
            post_key_hid(36 /* Return */, 0);
            sleep_ms(450);

            // Wait up to 5s for NSOpenPanel's Default button ("Import" / "Open" / "İçe Aktar") to be enabled and press it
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
                // Fallback: press Return on active file picker
                post_key_hid(36 /* Return */, 0);
            }

            // Watch briefly for Apple Passwords' post-selection confirmation dialog ("Import" / "İçe Aktar")
            emit_progress(progress_cb, progress_ctx, @"confirming_import", @"Confirming import in Apple Passwords…");
            NSArray<NSString *> *confirmLabels = @[
                @"Import", @"Import Passwords", @"Import Anyway", @"Continue",
                @"İçe Aktar", @"Parolaları İçe Aktar", @"Devam"
            ];
            for (int w = 0; w < 25; w++) {
                sleep_ms(150);
                AXUIElementRef confirmSheet = find_open_panel(appEl);
                if (confirmSheet) {
                    AXUIElementRef confirmBtn = find_ax_element(confirmSheet, 6, 80, ^BOOL(AXUIElementRef el) {
                        NSString *role = ax_string_attr(el, kAXRoleAttribute);
                        if (![role isEqualToString:@"AXButton"]) return NO;
                        NSString *title = ax_string_attr(el, kAXTitleAttribute);
                        return str_equals_any_ci(title, confirmLabels) && ax_bool_attr(el, kAXEnabledAttribute);
                    });
                    if (confirmBtn) {
                        ax_press(confirmBtn);
                        CFRelease(confirmBtn);
                        CFRelease(confirmSheet);
                        break;
                    }
                    CFRelease(confirmSheet);
                }
            }

            res.imported_via_csv = 1;
        }

        CFRelease(importItem);
        CFRelease(appEl);

        emit_progress(progress_cb, progress_ctx, @"done", @"Sync delivered to Apple Passwords!");
        res.code = 0;
        res.message = dup_nsstring(@"OK");
        return res;
    }
}

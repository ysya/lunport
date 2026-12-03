#import <AppKit/AppKit.h>
#import <WebKit/WebKit.h>
#import <libproc.h>

// These WebKit inspection selectors are used only by this local measurement tool.
@interface WKWebView (BenchmarkProcesses)
@property (readonly) pid_t _webProcessIdentifier;
@property (readonly) pid_t _gpuProcessIdentifier;
@end
@interface WKWebsiteDataStore (BenchmarkProcesses)
@property (readonly) pid_t _networkProcessIdentifier;
@end

static void printJSON(id value) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:value options:0 error:nil];
    fwrite(data.bytes, 1, data.length, stdout);
    putchar('\n');
    fflush(stdout);
}

@interface Reporter : NSObject <WKScriptMessageHandler, WKNavigationDelegate>
@end

@implementation Reporter
- (void)userContentController:(WKUserContentController *)controller didReceiveScriptMessage:(WKScriptMessage *)message {
    WKWebView *view = message.webView;
    WKWebsiteDataStore *store = view.configuration.websiteDataStore;
    if (![view respondsToSelector:@selector(_webProcessIdentifier)] ||
        ![view respondsToSelector:@selector(_gpuProcessIdentifier)] ||
        ![store respondsToSelector:@selector(_networkProcessIdentifier)]) {
        printJSON(@{@"error": @"This WebKit version does not expose renderer process IDs"});
        return;
    }
    NSMutableDictionary *result = [message.body mutableCopy];
    NSScreen *screen = view.window.screen;
    result[@"display"] = @[screen.deviceDescription[@"NSScreenNumber"], @(screen.backingScaleFactor)];
    result[@"maximumFramesPerSecond"] = @(screen.maximumFramesPerSecond);
    result[@"pids"] = @{@"host": @(getpid()), @"web": @(view._webProcessIdentifier),
                        @"gpu": @(view._gpuProcessIdentifier), @"network": @(store._networkProcessIdentifier)};
    printJSON(result);
}
- (void)webViewWebContentProcessDidTerminate:(WKWebView *)view {
    printJSON(@{@"error": @"Web content process terminated"});
}
- (void)webView:(WKWebView *)view didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    printJSON(@{@"error": error.localizedDescription});
}
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc == 3 && strcmp(argv[1], "--footprint") == 0) {
            struct rusage_info_v0 usage = {0};
            pid_t pid = [[NSString stringWithUTF8String:argv[2]] intValue];
            if (pid <= 0 || proc_pid_rusage(pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage) != 0) {
                perror("proc_pid_rusage");
                return 1;
            }
            printf("%llu\n", usage.ri_phys_footprint);
            return 0;
        }
        if (argc != 2) return 2;
        NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:argv[1]]];
        if (![url.scheme isEqual:@"http"] || ![url.host isEqual:@"127.0.0.1"]) return 2;
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        WKWebViewConfiguration *config = [[WKWebViewConfiguration alloc] init];
        config.websiteDataStore = [WKWebsiteDataStore nonPersistentDataStore];
        Reporter *reporter = [[Reporter alloc] init];
        [config.userContentController addScriptMessageHandler:reporter name:@"result"];
        NSRect bounds = NSMakeRect(0, 0, 1280, 800);
        NSWindow *window = [[NSWindow alloc] initWithContentRect:bounds
            styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
            backing:NSBackingStoreBuffered defer:NO screen:NSScreen.screens.firstObject];
        WKWebView *view = [[WKWebView alloc] initWithFrame:bounds configuration:config];
        view.navigationDelegate = reporter;
        window.contentView = view;
        window.title = @"Lunport WebKit terminal benchmark";
        [window center];
        [window makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
        [view loadRequest:[NSURLRequest requestWithURL:url]];
        [NSApp run];
    }
    return 0;
}

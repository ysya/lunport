#import <AppKit/AppKit.h>
#import <WebKit/WebKit.h>

@interface LunportPreferencesReader : NSObject <WKNavigationDelegate, WKURLSchemeHandler>
@property (nonatomic, strong) NSURL *url;
@property (nonatomic, strong) NSData *document;
@property (nonatomic, copy) NSString *script;
@property (nonatomic, copy) NSString *result;
@property (nonatomic) BOOL finished;
@end

@implementation LunportPreferencesReader

- (void)webView:(WKWebView *)webView startURLSchemeTask:(id<WKURLSchemeTask>)task
{
    if (!self.document || ![task.request.URL isEqual:self.url]) {
        [task didFailWithError:[NSError errorWithDomain:NSURLErrorDomain
                                                  code:NSURLErrorResourceUnavailable
                                              userInfo:nil]];
        return;
    }
    NSHTTPURLResponse *response = [[NSHTTPURLResponse alloc] initWithURL:self.url
        statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{
            @"Content-Type": @"text/html; charset=utf-8",
            @"Cache-Control": @"no-store",
            @"Content-Security-Policy": @"default-src 'none'",
        }];
    [task didReceiveResponse:response];
    [task didReceiveData:self.document];
    [task didFinish];
}

- (void)webView:(WKWebView *)webView stopURLSchemeTask:(id<WKURLSchemeTask>)task {}

- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action
    decisionHandler:(void (^)(WKNavigationActionPolicy))decide
{
    decide(action.targetFrame.isMainFrame && [action.request.URL isEqual:self.url]
        ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation
{
    if (![webView.URL isEqual:self.url]) {
        self.finished = YES;
        return;
    }
    [webView evaluateJavaScript:self.script inFrame:nil inContentWorld:WKContentWorld.defaultClientWorld
        completionHandler:^(id value, NSError *error) {
            if (!error && [value isKindOfClass:NSString.class])
                self.result = value;
            self.finished = YES;
        }];
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error
{
    self.finished = YES;
}

- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error
{
    self.finished = YES;
}

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView
{
    self.finished = YES;
}

@end

static void initialize_app(void)
{
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
    [NSApp finishLaunching];
}

static void run_iteration(void)
{
    [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
}

int lunport_read_wk_preferences(const char *url, const char *document, const char *script,
    const char *bundle_id, const unsigned char *fixture_id, char *output, size_t capacity)
{
    @autoreleasepool {
        if (!NSThread.isMainThread)
            return 1;
        if (!fixture_id && ![NSBundle.mainBundle.bundleIdentifier
                                isEqualToString:[NSString stringWithUTF8String:bundle_id]])
            return 2;

        initialize_app();
        WKWebViewConfiguration *config = [[WKWebViewConfiguration alloc] init];
        if (fixture_id) {
            if (@available(macOS 14.0, *)) {
                NSUUID *identifier = [[NSUUID alloc] initWithUUIDBytes:fixture_id];
                config.websiteDataStore = [WKWebsiteDataStore dataStoreForIdentifier:identifier];
            } else {
                return 3;
            }
        } else {
            config.websiteDataStore = WKWebsiteDataStore.defaultDataStore;
        }
        // Only the native script in a separate content world needs JavaScript.
        config.defaultWebpagePreferences.allowsContentJavaScript = NO;
        LunportPreferencesReader *reader = [[LunportPreferencesReader alloc] init];
        reader.url = [NSURL URLWithString:[NSString stringWithUTF8String:url]];
        reader.script = [NSString stringWithUTF8String:script];
        if (document) {
            reader.document = [NSData dataWithBytes:document length:strlen(document)];
            [config setURLSchemeHandler:reader forURLScheme:reader.url.scheme];
        }
        WKWebView *view = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, 64, 64) configuration:config];
        view.navigationDelegate = reader;
        [view loadRequest:[NSURLRequest requestWithURL:reader.url
                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                       timeoutInterval:10]];
        while (!reader.finished)
            run_iteration();
        view.navigationDelegate = nil;
        if (!reader.result || ![reader.result getCString:output maxLength:capacity encoding:NSUTF8StringEncoding])
            return 1;
        return 0;
    }
}

int lunport_clean_wk_preferences_fixture(const unsigned char *fixture_id)
{
    @autoreleasepool {
        if (@available(macOS 14.0, *)) {
            initialize_app();
            // Initialize WebKit's process pool with a nonpersistent store before
            // removing a store that no web view in this process has opened.
            WKWebViewConfiguration *config = [[WKWebViewConfiguration alloc] init];
            config.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
            WKWebView *view = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, 64, 64)
                                               configuration:config];
            [view loadHTMLString:@"<!doctype html>" baseURL:nil];
            NSUUID *identifier = [[NSUUID alloc] initWithUUIDBytes:fixture_id];
            __block BOOL finished = NO;
            __block BOOL succeeded = NO;
            [WKWebsiteDataStore removeDataStoreForIdentifier:identifier completionHandler:^(NSError *error) {
                succeeded = error == nil;
                finished = YES;
            }];
            while (!finished)
                run_iteration();
            [view stopLoading];
            return succeeded ? 0 : 1;
        }
        return 1;
    }
}

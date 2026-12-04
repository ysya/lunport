#include <dlfcn.h>
#include <string.h>

#include <webkit2/webkit2.h>

// Load WebKitGTK only in the disposable reader. Every symbol is available in the
// 4.1 ABI, including runtimes preceding evaluate_javascript (added in WebKit 2.40).
#define WEBKIT_FUNCTIONS(X) \
    X(g_free) \
    X(g_main_context_iteration) \
    X(g_memory_input_stream_new_from_data) \
    X(g_object_ref_sink) \
    X(g_object_unref) \
    X(g_signal_connect_data) \
    X(g_strcmp0) \
    X(gtk_init_check) \
    X(gtk_widget_destroy) \
    X(jsc_value_is_string) \
    X(jsc_value_to_string) \
    X(webkit_javascript_result_get_js_value) \
    X(webkit_javascript_result_unref) \
    X(webkit_navigation_action_get_request) \
    X(webkit_navigation_policy_decision_get_navigation_action) \
    X(webkit_policy_decision_ignore) \
    X(webkit_security_manager_register_uri_scheme_as_secure) \
    X(webkit_settings_set_enable_javascript_markup) \
    X(webkit_uri_request_get_uri) \
    X(webkit_uri_scheme_request_finish) \
    X(webkit_uri_scheme_request_get_uri) \
    X(webkit_web_context_get_security_manager) \
    X(webkit_web_context_new_with_website_data_manager) \
    X(webkit_web_context_register_uri_scheme) \
    X(webkit_web_view_get_settings) \
    X(webkit_web_view_get_uri) \
    X(webkit_web_view_load_uri) \
    X(webkit_web_view_new_with_context) \
    X(webkit_web_view_run_javascript_in_world) \
    X(webkit_web_view_run_javascript_in_world_finish) \
    X(webkit_website_data_manager_new)

G_GNUC_BEGIN_IGNORE_DEPRECATIONS
static struct {
#define DECLARE(symbol) __typeof__(&symbol) p_##symbol;
    WEBKIT_FUNCTIONS(DECLARE)
#undef DECLARE
} api;
G_GNUC_END_IGNORE_DEPRECATIONS

static gboolean load_webkit(void)
{
    // GTK registers global types, so keep this library loaded for the process lifetime.
    void *library = dlopen("libwebkit2gtk-4.1.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!library)
        return FALSE;
#define LOAD(symbol)                 \
    api.p_##symbol = dlsym(library, #symbol); \
    if (!api.p_##symbol)                \
        return FALSE;
    WEBKIT_FUNCTIONS(LOAD)
#undef LOAD
    return TRUE;
}

struct Reader {
    const char *url;
    const char *document;
    const char *script;
    char *output;
    size_t capacity;
    gboolean finished;
    gboolean succeeded;
};

static void serve_page(WebKitURISchemeRequest *request, gpointer data)
{
    struct Reader *reader = data;
    gboolean matches = api.p_g_strcmp0(api.p_webkit_uri_scheme_request_get_uri(request), reader->url) == 0;
    const char *body = matches ? reader->document : "";
    size_t length = strlen(body);
    GInputStream *stream = api.p_g_memory_input_stream_new_from_data(body, length, NULL);
    api.p_webkit_uri_scheme_request_finish(request, stream, length, "text/html; charset=utf-8");
    api.p_g_object_unref(stream);
}

static gboolean decide_policy(WebKitWebView *view, WebKitPolicyDecision *decision,
    WebKitPolicyDecisionType type, gpointer data)
{
    struct Reader *reader = data;
    (void)view;
    if (type == WEBKIT_POLICY_DECISION_TYPE_RESPONSE)
        return FALSE;
    if (type == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION) {
        WebKitNavigationAction *action = api.p_webkit_navigation_policy_decision_get_navigation_action(
            (WebKitNavigationPolicyDecision *)decision);
        WebKitURIRequest *request = api.p_webkit_navigation_action_get_request(action);
        if (api.p_g_strcmp0(api.p_webkit_uri_request_get_uri(request), reader->url) == 0)
            return FALSE;
    }
    api.p_webkit_policy_decision_ignore(decision);
    return TRUE;
}

static void script_finished(GObject *view, GAsyncResult *result, gpointer data)
{
    struct Reader *reader = data;
    WebKitJavascriptResult *evaluation = api.p_webkit_web_view_run_javascript_in_world_finish(
        (WebKitWebView *)view, result, NULL);
    if (evaluation) {
        JSCValue *value = api.p_webkit_javascript_result_get_js_value(evaluation);
        if (value && api.p_jsc_value_is_string(value)) {
            char *json = api.p_jsc_value_to_string(value);
            if (json && strlen(json) < reader->capacity) {
                memcpy(reader->output, json, strlen(json) + 1);
                reader->succeeded = TRUE;
            }
            api.p_g_free(json);
        }
        api.p_webkit_javascript_result_unref(evaluation);
    }
    reader->finished = TRUE;
}

static void loaded(WebKitWebView *view, WebKitLoadEvent event, gpointer data)
{
    struct Reader *reader = data;
    if (event == WEBKIT_LOAD_FINISHED && !reader->finished) {
        if (api.p_g_strcmp0(api.p_webkit_web_view_get_uri(view), reader->url) != 0) {
            reader->finished = TRUE;
            return;
        }
        api.p_webkit_web_view_run_javascript_in_world(view, reader->script,
            "lunport-preferences", NULL, script_finished, reader);
    }
}

static gboolean failed(WebKitWebView *view, WebKitLoadEvent event, const char *uri,
    GError *error, gpointer data)
{
    (void)view;
    (void)event;
    (void)uri;
    (void)error;
    ((struct Reader *)data)->finished = TRUE;
    return TRUE;
}

int lunport_read_gtk_preferences(const char *directory, const char *url, const char *document,
    const char *script, char *output, size_t capacity)
{
    if (!load_webkit())
        return 2;
    if (!api.p_gtk_init_check(NULL, NULL))
        return 1;

    struct Reader reader = { .url = url, .document = document, .script = script,
        .output = output, .capacity = capacity };
    WebKitWebsiteDataManager *manager = api.p_webkit_website_data_manager_new(
        "base-data-directory", directory, "base-cache-directory", directory, NULL);
    WebKitWebContext *context = api.p_webkit_web_context_new_with_website_data_manager(manager);
    api.p_g_object_unref(manager);
    if (document) {
        api.p_webkit_security_manager_register_uri_scheme_as_secure(
            api.p_webkit_web_context_get_security_manager(context), "tauri");
        api.p_webkit_web_context_register_uri_scheme(context, "tauri", serve_page, &reader, NULL);
    }

    WebKitWebView *view = api.p_g_object_ref_sink(api.p_webkit_web_view_new_with_context(context));
    api.p_webkit_settings_set_enable_javascript_markup(api.p_webkit_web_view_get_settings(view), FALSE);
    api.p_g_signal_connect_data(view, "decide-policy", G_CALLBACK(decide_policy), &reader, NULL, 0);
    api.p_g_signal_connect_data(view, "load-failed", G_CALLBACK(failed), &reader, NULL, 0);
    api.p_g_signal_connect_data(view, "load-changed", G_CALLBACK(loaded), &reader, NULL, 0);
    api.p_webkit_web_view_load_uri(view, url);
    while (!reader.finished)
        api.p_g_main_context_iteration(NULL, TRUE);

    api.p_gtk_widget_destroy((GtkWidget *)view);
    api.p_g_object_unref(view);
    api.p_g_object_unref(context);
    return reader.succeeded ? 0 : 1;
}

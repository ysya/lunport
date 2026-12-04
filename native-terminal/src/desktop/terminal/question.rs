//! A terminal's question to the person, the server's identity or a credential, in a window of its own as the web interface asks
//! it: the terminal stays in its tab, waiting, while the window asks.
use gpui::{App, AppContext, Entity};
use lunport_service::desktop_core::terminal::Prompt;

/// The question's window stays open while this lives. The terminal that asked holds it: dropping it, when the question is
/// answered, the terminal ends or its tab or window closes, closes the window.
pub(crate) struct Asked;

/// Opens the window of `prompt` and gives back what keeps it open. `answer` sends the person's answer to the terminal; closing
/// the window refuses the question.
pub(crate) fn ask(
    prompt: Prompt,
    answer: impl Fn(&Prompt, Option<String>) -> Result<(), String> + 'static,
    cx: &mut App,
) -> Entity<Asked> {
    let asked = cx.new(|_| Asked);
    // The titles of the web interface's own windows for these questions.
    let title = match &prompt {
        Prompt::HostKey(_) => "Lunport",
        Prompt::Authentication(_) => "Lunport — Authentication",
    };
    // A window that cannot open has refused the question already.
    if let Ok(window) = crate::approval::open_window(title, None, prompt, answer, cx) {
        cx.observe_release(&asked, move |_, cx| {
            cx.defer(move |cx| {
                let _ = window.update(cx, |_, window, _| window.remove_window());
            });
        })
        .detach();
    }
    asked
}

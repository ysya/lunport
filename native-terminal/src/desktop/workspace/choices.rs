use gpui::{App, Entity, SharedString, Window, prelude::*};
use gpui_component::{
    IndexPath,
    select::{SelectItem, SelectState},
};

#[derive(Clone)]
pub(super) struct Choice<T>(SharedString, T);

impl<T: Clone> SelectItem for Choice<T> {
    type Value = T;
    fn title(&self) -> SharedString {
        self.0.clone()
    }
    fn value(&self) -> &T {
        &self.1
    }
}

pub(super) type Choices<T> = Entity<SelectState<Vec<Choice<T>>>>;

/// The items of a choice, to replace what it offers.
pub(super) fn choice_list<T>(options: impl IntoIterator<Item = (impl Into<SharedString>, T)>) -> Vec<Choice<T>> {
    options
        .into_iter()
        .map(|(label, value)| Choice(label.into(), value))
        .collect()
}

pub(super) fn choices<T: Clone + PartialEq + 'static>(
    options: impl IntoIterator<Item = (impl Into<SharedString>, T)>,
    selected: Option<&T>,
    window: &mut Window,
    cx: &mut App,
) -> Choices<T> {
    let items = choice_list(options);
    let index = selected
        .and_then(|v| items.iter().position(|item| &item.1 == v))
        .map(IndexPath::new);
    cx.new(|cx| SelectState::new(items, index, window, cx))
}

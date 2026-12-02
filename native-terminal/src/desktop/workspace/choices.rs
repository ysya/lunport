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

pub(super) fn choices<T: Clone + PartialEq + 'static>(
    options: impl IntoIterator<Item = (impl Into<SharedString>, T)>,
    selected: Option<&T>,
    window: &mut Window,
    cx: &mut App,
) -> Choices<T> {
    let items: Vec<_> = options
        .into_iter()
        .map(|(label, value)| Choice(label.into(), value))
        .collect();
    let index = selected
        .and_then(|v| items.iter().position(|item| &item.1 == v))
        .map(IndexPath::new);
    cx.new(|cx| SelectState::new(items, index, window, cx))
}

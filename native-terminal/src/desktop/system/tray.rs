use crate::i18n::tr;
use lunport_service::desktop_core::system::{RecordTrayItem, tray_image};
use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuItem, PredefinedMenuItem},
};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Model {
    pub language: crate::i18n::Language,
    pub visible: bool,
    pub hosts: Vec<RecordTrayItem>,
}

#[derive(Default)]
struct NativeTray {
    icon: Option<TrayIcon>,
    model: Option<Model>,
}
impl NativeTray {
    fn update(&mut self, model: Model) -> Result<(), String> {
        if self.model.as_ref() == Some(&model) {
            return Ok(());
        }
        if !model.visible {
            self.icon.take();
            self.model = Some(model);
            return Ok(());
        }
        let menu = Menu::new();
        let append =
            |item: &dyn tray_icon::menu::IsMenuItem| menu.append(item).map_err(|e| e.to_string());
        for host in &model.hosts {
            append(&MenuItem::with_id(
                host.id.clone(),
                &host.label,
                host.enabled,
                None,
            ))?;
        }
        if !model.hosts.is_empty() {
            append(&PredefinedMenuItem::separator())?;
        }
        append(&MenuItem::with_id(
            "connections",
            tr("Open Lunport"),
            true,
            None,
        ))?;
        append(&MenuItem::with_id("settings", tr("Settings…"), true, None))?;
        append(&MenuItem::with_id("quit", tr("Quit"), true, None))?;
        if let Some(icon) = &self.icon {
            icon.set_menu(Some(Box::new(menu)));
        } else {
            let (rgba, w, h) = tray_image();
            let icon = Icon::from_rgba(rgba, w, h).map_err(|e| e.to_string())?;
            self.icon = Some(
                TrayIconBuilder::new()
                    .with_icon(icon)
                    .with_icon_as_template(cfg!(target_os = "macos"))
                    .with_tooltip(lunport_service::identity::current().product_name)
                    .with_menu(Box::new(menu))
                    .with_menu_on_left_click(true)
                    .build()
                    .map_err(|e| e.to_string())?,
            );
        }
        self.model = Some(model);
        Ok(())
    }
}

pub(super) struct Tray {
    #[cfg(not(target_os = "linux"))]
    native: NativeTray,
    #[cfg(target_os = "linux")]
    channel: async_channel::Sender<Model>,
    report: async_channel::Sender<super::Event>,
}

impl Tray {
    pub fn new(report: async_channel::Sender<super::Event>) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            let (channel, requests) = async_channel::unbounded::<Model>();
            let events = report.clone();
            // AppIndicator requires all GTK objects and its event loop on the same thread.
            std::thread::Builder::new()
                .name("desktop-tray".into())
                .spawn(move || {
                    if gtk::init().is_err() {
                        let _ = events.try_send(super::Event::TrayState(Err(
                            tr("Could not initialize the system tray.").into(),
                        )));
                        return;
                    }
                    if let Some(settings) = gtk::Settings::default() {
                        use gtk::prelude::GtkSettingsExt;
                        let changed = events.clone();
                        let _ = events.try_send(super::Event::ReduceMotion(!settings.is_gtk_enable_animations()));
                        settings.connect_gtk_enable_animations_notify(move |settings| {
                            let _ = changed.try_send(super::Event::ReduceMotion(!settings.is_gtk_enable_animations()));
                        });
                    }
                    let panel = super::panel::Panel::new();
                    let mut present = panel.present();
                    let monitor = events.clone();
                    let _ = monitor.try_send(super::Event::PanelAvailable(present));
                    gtk::glib::timeout_add_seconds_local(2, move || {
                        let next = panel.present();
                        if next != present {
                            present = next;
                            let _ = monitor.try_send(super::Event::PanelAvailable(next));
                        }
                        gtk::glib::ControlFlow::Continue
                    });
                    gtk::glib::MainContext::default().spawn_local(async move {
                        let mut native = NativeTray::default();
                        while let Ok(mut model) = requests.recv().await {
                            while let Ok(latest) = requests.try_recv() {
                                model = latest;
                            }
                            let visible = model.visible;
                            let result = native.update(model).map(|_| visible);
                            let _ = events.try_send(super::Event::TrayState(result));
                        }
                        gtk::main_quit();
                    });
                    gtk::main();
                })
                .map_err(|e| e.to_string())?;
            Ok(Self { channel, report })
        }
        #[cfg(not(target_os = "linux"))]
        Ok(Self {
            native: NativeTray::default(),
            report,
        })
    }
    pub fn update(&mut self, model: Model) {
        #[cfg(target_os = "linux")]
        if self.channel.try_send(model).is_err() {
            let _ = self.report.try_send(super::Event::TrayState(Err(
                tr("The system tray is unavailable.").into(),
            )));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let visible = model.visible;
            let result = self.native.update(model).map(|_| visible);
            let _ = self.report.try_send(super::Event::TrayState(result));
        }
    }
}

//! Offline verification harness: renders every screen at fixed window sizes and
//! writes a PNG per screen through egui's own screenshot path.
//!
//! This exists so the layout can be *looked at* rather than assumed. It drives
//! the real application: the same shell, the same widgets, the same content.

use std::path::PathBuf;

use egui::ViewportCommand;

use crate::app::Screen;
use crate::core::config::{AppConfig, UiMode};

/// Frames rendered before the screenshot is requested (lets layout settle).
const SETTLE_FRAMES: u32 = 5;
/// Frames to wait for the GPU read-back before giving up on a shot.
const WAIT_FRAMES: u32 = 120;

const SIZES: [(u32, u32); 2] = [(1080, 680), (1360, 860)];
const SCREENS: [Screen; 15] = [
    Screen::Startup,
    Screen::Dashboard,
    Screen::Lab,
    Screen::Recon,
    Screen::Enumeration,
    Screen::Vulnerabilities,
    Screen::Web,
    Screen::WindowsAudit,
    Screen::LocalAnalysis,
    Screen::Modules,
    Screen::Console,
    Screen::Evidence,
    Screen::Learning,
    Screen::Reports,
    Screen::Settings,
];

#[derive(Clone, Copy)]
pub struct Frame {
    pub screen: Screen,
    pub mode: UiMode,
    pub width: u32,
    pub height: u32,
}

pub struct Capture {
    dir: PathBuf,
    frames: Vec<Frame>,
    index: usize,
    settle: u32,
    waiting: u32,
    requested: bool,
    saved: Vec<PathBuf>,
    failed: Vec<String>,
}

impl Capture {
    pub fn new(dir: PathBuf) -> Self {
        let mut frames = Vec::with_capacity(SIZES.len() * SCREENS.len() * 2);
        for (width, height) in SIZES {
            for mode in [UiMode::Skid, UiMode::LulzSec] {
                for screen in SCREENS {
                    frames.push(Frame {
                        screen,
                        mode,
                        width,
                        height,
                    });
                }
            }
        }
        Self {
            dir,
            frames,
            index: 0,
            settle: 0,
            waiting: 0,
            requested: false,
            saved: Vec::new(),
            failed: Vec::new(),
        }
    }

    pub fn active(&self) -> bool {
        self.index < self.frames.len()
    }

    pub fn current(&self) -> Option<Frame> {
        self.frames.get(self.index).copied()
    }

    /// True while the startup screen is being held open for a shot.
    pub fn holds_startup(&self) -> bool {
        matches!(self.current(), Some(frame) if frame.screen == Screen::Startup)
    }

    /// Advances the harness by one frame. `None` while work remains; the final
    /// call returns the summary line to print before the process exits.
    pub fn step(
        &mut self,
        ctx: &egui::Context,
        screen: &mut Screen,
        cfg: &mut AppConfig,
    ) -> Option<String> {
        if !self.active() {
            return None;
        }
        let frame = self.frames[self.index];
        *screen = frame.screen;
        cfg.ui_mode = frame.mode.slug().to_string();

        if self.settle < SETTLE_FRAMES {
            if self.settle == 0 {
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(egui::vec2(
                    frame.width as f32,
                    frame.height as f32,
                )));
                ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
                let _ = std::fs::create_dir_all(&self.dir);
            }
            self.settle += 1;
            ctx.request_repaint();
            return None;
        }

        if !self.requested {
            // A zero-sized or minimised viewport makes the GL read-back panic
            // inside chunks_exact(0). Wait for a real surface, and nudge the
            // window back to the requested size if the compositor hid it.
            let ready = ctx.input(|input| {
                let viewport = input.viewport();
                !viewport.minimized.unwrap_or(false)
                    && viewport
                        .inner_rect
                        .map(|rect| rect.width() >= 32.0 && rect.height() >= 32.0)
                        .unwrap_or(false)
            });
            if !ready {
                self.waiting += 1;
                if self.waiting % 60 == 0 {
                    ctx.send_viewport_cmd(ViewportCommand::InnerSize(egui::vec2(
                        frame.width as f32,
                        frame.height as f32,
                    )));
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                if self.waiting > WAIT_FRAMES {
                    let note = format!(
                        "{} at {}x{}: the window never exposed a drawable surface",
                        frame.screen.label(),
                        frame.width,
                        frame.height
                    );
                    println!("capture failed — {note}");
                    self.failed.push(note);
                    self.advance();
                } else {
                    ctx.request_repaint();
                }
                return None;
            }
            ctx.send_viewport_cmd(ViewportCommand::Screenshot);
            self.requested = true;
            self.waiting = 0;
            ctx.request_repaint();
            return None;
        }

        let image = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });

        match image {
            Some(image) => {
                let name = format!(
                    "{:02}-{}-{}x{}.png",
                    self.index + 1,
                    frame.screen.slug(),
                    frame.width,
                    frame.height
                );
                let path = self.dir.join(name);
                let pixels: Vec<u8> = image
                    .pixels
                    .iter()
                    .flat_map(|pixel| [pixel.r(), pixel.g(), pixel.b(), 255])
                    .collect();
                match image::save_buffer(
                    &path,
                    &pixels,
                    image.size[0] as u32,
                    image.size[1] as u32,
                    image::ExtendedColorType::Rgba8,
                ) {
                    Ok(()) => {
                        println!(
                            "captured {} — {}x{}",
                            path.display(),
                            image.size[0],
                            image.size[1]
                        );
                        self.saved.push(path);
                    }
                    Err(err) => {
                        let note = format!("{}: save failed ({err})", path.display());
                        println!("capture failed — {note}");
                        self.failed.push(note);
                    }
                }
                self.advance();
            }
            None => {
                self.waiting += 1;
                if self.waiting > WAIT_FRAMES {
                    let note = format!(
                        "{} at {}x{}: the backend never returned a screenshot",
                        frame.screen.label(),
                        frame.width,
                        frame.height
                    );
                    println!("capture failed — {note}");
                    self.failed.push(note);
                    self.advance();
                } else {
                    ctx.request_repaint();
                }
            }
        }

        if self.active() {
            None
        } else {
            Some(self.summary())
        }
    }

    fn advance(&mut self) {
        self.index += 1;
        self.settle = 0;
        self.waiting = 0;
        self.requested = false;
    }

    pub fn summary(&self) -> String {
        format!(
            "capture finished: {} saved, {} failed in {}",
            self.saved.len(),
            self.failed.len(),
            self.dir.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_covers_every_screen_at_both_sizes() {
        let capture = Capture::new(PathBuf::from("target/capture"));
        assert_eq!(capture.frames.len(), SIZES.len() * SCREENS.len() * 2);
        assert_eq!(capture.frames.len(), 60);
        assert_eq!(capture.frames[0].mode, UiMode::Skid);
        assert_eq!(capture.frames[SCREENS.len()].mode, UiMode::LulzSec);
        assert!(capture.active());
        assert_eq!(capture.current().unwrap().screen, Screen::Startup);
        assert_eq!(capture.frames.last().unwrap().width, 1360);
        assert_eq!(capture.frames.last().unwrap().height, 860);
    }

    #[test]
    fn startup_is_held_for_its_shot() {
        let mut capture = Capture::new(PathBuf::from("target/capture"));
        assert!(capture.holds_startup());
        capture.advance();
        assert!(!capture.holds_startup());
        assert_eq!(capture.current().unwrap().screen, Screen::Dashboard);
        while capture.active() {
            capture.advance();
        }
        assert!(!capture.active());
    }
}

//! The four security levels and the rules behind them.
//!
//! Every number and every preference name here was read out of the reference
//! program's own security-level engine (`SecurityLevel.sys.mjs`). The level is
//! stored as an integer slider value; "Custom" is a flag, not a value.

/// Which security level is selected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Standard,
    Safer,
    Safest,
    Custom,
}

impl Level {
    /// The three levels a person can actually choose, in the order the program
    /// shows them.
    pub const CHOOSABLE: [Level; 3] = [Level::Standard, Level::Safer, Level::Safest];

    /// The slider value the reference program stores for this level.
    pub fn slider_value(self) -> Option<i32> {
        match self {
            Level::Safest => Some(1),
            Level::Safer => Some(2),
            Level::Standard => Some(4),
            Level::Custom => None,
        }
    }

    /// Turn a stored slider value back into a level, migrating the retired
    /// value 3 to Safer and falling back to Safest for anything out of range.
    pub fn from_slider(value: i32) -> Level {
        match value {
            1 => Level::Safest,
            2 | 3 => Level::Safer,
            4 => Level::Standard,
            _ => Level::Safest,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Level::Standard => "Standard",
            Level::Safer => "Safer",
            Level::Safest => "Safest",
            Level::Custom => "Custom",
        }
    }

    /// A short tag used when a level needs naming in one word.
    pub fn tag(self) -> &'static str {
        match self {
            Level::Standard => "standard",
            Level::Safer => "safer",
            Level::Safest => "safest",
            Level::Custom => "custom",
        }
    }

    /// The one-line summary the program shows under the level name.
    pub fn summary(self) -> &'static str {
        match self {
            Level::Standard => "All browser and website features are enabled.",
            Level::Safer => {
                "Disables website features that are often dangerous, causing some sites to lose functionality."
            }
            Level::Safest => {
                "Only allows website features required for static sites and basic services. These changes affect images, media, and scripts."
            }
            Level::Custom => {
                "Your custom browser preferences have resulted in unusual security settings. For security and privacy reasons, we recommend you choose one of the default security levels."
            }
        }
    }

    /// The bullet points the program lists for this level.
    pub fn bullets(self) -> &'static [&'static str] {
        match self {
            Level::Safer => &[
                "JavaScript is disabled on non-HTTPS sites.",
                "Some fonts and math symbols are disabled.",
                "Audio and video (HTML5 media), and WebGL are click-to-play.",
            ],
            Level::Safest => &[
                "JavaScript is disabled by default on all sites.",
                "Some fonts, icons, math symbols, and images are disabled.",
                "Audio and video (HTML5 media), and WebGL are click-to-play.",
            ],
            _ => &[],
        }
    }
}

/// The nine preferences the reference program binds to the security slider.
/// Written exactly as it writes them: a comma in its table means the level
/// leaves that preference alone, and no level here leaves one alone.
pub struct ControlledPref {
    pub name: &'static str,
    /// [Safest, Safer, Standard]
    pub values: [bool; 3],
    pub effect: &'static str,
}

pub const CONTROLLED_PREFS: &[ControlledPref] = &[
    ControlledPref {
        name: "javascript.options.ion",
        values: [false, false, true],
        effect: "The JIT compiler's Ion tier.",
    },
    ControlledPref {
        name: "javascript.options.baselinejit",
        values: [false, false, true],
        effect: "The JIT compiler's baseline tier.",
    },
    ControlledPref {
        name: "javascript.options.native_regexp",
        values: [false, false, true],
        effect: "Native regular-expression code.",
    },
    ControlledPref {
        name: "mathml.disabled",
        values: [true, true, false],
        effect: "Mathematical markup in pages.",
    },
    ControlledPref {
        name: "gfx.font_rendering.graphite.enabled",
        values: [false, false, true],
        effect: "Graphite font rendering.",
    },
    ControlledPref {
        name: "gfx.font_rendering.opentype_svg.enabled",
        values: [false, false, true],
        effect: "SVG inside OpenType fonts.",
    },
    ControlledPref {
        name: "svg.disabled",
        values: [true, false, false],
        effect: "Scalable vector images in pages.",
    },
    ControlledPref {
        name: "javascript.options.asmjs",
        values: [false, false, false],
        effect: "asm.js, off at every level on purpose.",
    },
    ControlledPref {
        name: "javascript.options.wasm",
        values: [true, true, true],
        effect: "WebAssembly. The table says on everywhere, but the program forces it on and lets the capability table below do the blocking instead.",
    },
];

/// The capability set a site gets. This is where media, WebGL and scripts are
/// actually turned off; the preferences above cannot express them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub fetch: bool,
    pub font: bool,
    pub frame: bool,
    pub media: bool,
    pub object: bool,
    pub other: bool,
    pub script: bool,
    pub wasm: bool,
    pub webgl: bool,
    pub noscript: bool,
}

impl Capabilities {
    pub const MAXIMUM: Capabilities = Capabilities {
        fetch: true,
        font: true,
        frame: true,
        media: true,
        object: true,
        other: true,
        script: true,
        wasm: true,
        webgl: true,
        noscript: true,
    };

    pub const MINIMUM: Capabilities = Capabilities {
        fetch: false,
        font: false,
        frame: true,
        media: false,
        object: false,
        other: true,
        script: false,
        wasm: false,
        webgl: false,
        noscript: true,
    };

    /// Safer's default set for an https site.
    pub const SAFER_DEFAULT: Capabilities = Capabilities {
        fetch: true,
        font: true,
        frame: true,
        media: false,
        object: true,
        other: true,
        script: true,
        wasm: false,
        webgl: false,
        noscript: true,
    };

    /// Safer's set for a plain-http site.
    pub const SAFER_UNTRUSTED: Capabilities = Capabilities {
        fetch: false,
        font: true,
        frame: true,
        media: false,
        object: true,
        other: true,
        script: false,
        wasm: false,
        webgl: false,
        noscript: true,
    };

    pub fn allows_script(self) -> bool {
        self.script
    }

    /// The capability names in the reference program's own order.
    pub fn names(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (on, name) in [
            (self.fetch, "fetch"),
            (self.font, "font"),
            (self.frame, "frame"),
            (self.media, "media"),
            (self.object, "object"),
            (self.other, "other"),
            (self.script, "script"),
            (self.wasm, "wasm"),
            (self.webgl, "webgl"),
            (self.noscript, "noscript"),
        ] {
            if on {
                out.push(name);
            }
        }
        out
    }
}

/// What a given level does to a site, before knowing whether the site is
/// secure. `secure` means https (an onion address always counts as secure).
pub fn capabilities_for(level: Level, secure: bool) -> Capabilities {
    match level {
        Level::Standard => Capabilities::MAXIMUM,
        Level::Safer => {
            if secure {
                Capabilities::SAFER_DEFAULT
            } else {
                Capabilities::SAFER_UNTRUSTED
            }
        }
        Level::Safest => Capabilities::MINIMUM,
        // Custom keeps whatever the person set; the starting point is Standard.
        Level::Custom => Capabilities::MAXIMUM,
    }
}

/// The level a stored slider value would be restored as, with the migration
/// and the out-of-range fallback applied. Shown in the levels pane so the
/// stored value and the effective level can be told apart.
pub fn restored_from(stored: i32) -> (Level, bool) {
    let level = Level::from_slider(stored);
    // A value the program no longer uses is worth pointing out.
    let migrated = stored == 3 || !(1..=4).contains(&stored);
    (level, migrated)
}

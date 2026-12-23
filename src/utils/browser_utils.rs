pub struct Browsers;

impl Browsers {
    pub fn ubuntu(browser: &str) -> [String; 3] {
        [
            "Ubuntu".to_string(),
            browser.to_string(),
            "22.04.4".to_string(),
        ]
    }

    pub fn mac_os(browser: &str) -> [String; 3] {
        [
            "Mac OS".to_string(),
            browser.to_string(),
            "14.4.1".to_string(),
        ]
    }

    pub fn baileys(browser: &str) -> [String; 3] {
        [
            "Baileys".to_string(),
            browser.to_string(),
            "6.5.0".to_string(),
        ]
    }

    pub fn windows(browser: &str) -> [String; 3] {
        [
            "Windows".to_string(),
            browser.to_string(),
            "10.0.22631".to_string(),
        ]
    }

    pub fn android(browser: &str) -> [String; 3] {
        [browser.to_string(), "Android".to_string(), String::new()]
    }

    pub fn appropriate(browser: &str) -> [String; 3] {
        let os_name = match std::env::consts::OS {
            "macos" => "Mac OS",
            "windows" => "Windows",
            "android" => "Android",
            "freebsd" => "FreeBSD",
            "openbsd" => "OpenBSD",
            "solaris" => "Solaris",
            _ => "Ubuntu",
        };
        [os_name.to_string(), browser.to_string(), String::new()]
    }
}

pub fn get_platform_id(browser: &str) -> &'static str {
    match browser.to_ascii_uppercase().as_str() {
        "CHROME" => "1",
        "FIREFOX" => "2",
        "IE" => "3",
        "OPERA" => "4",
        "SAFARI" => "5",
        "EDGE" => "6",
        "DESKTOP" => "7",
        "IPAD" => "8",
        "ANDROID_TABLET" => "9",
        "OHANA" => "10",
        "ALOHA" => "11",
        "CATALINA" => "12",
        "TCL_TV" => "13",
        "IOS_PHONE" => "14",
        "IOS_CATALYST" => "15",
        "ANDROID" | "ANDROID_PHONE" => "16",
        "ANDROID_AMBIGUOUS" => "17",
        "WEAR_OS" => "18",
        "AR_WRIST" => "19",
        "AR_DEVICE" => "20",
        "UWP" => "21",
        "VR" => "22",
        "CLOUD_API" => "23",
        "SMARTGLASSES" => "24",
        "WAIL" => "25",
        "WASS" => "26",
        "BUSINESS_BACK_OFFICE" => "27",
        "WAIL_WAI" => "28",
        "WAIL_ALEXA" => "29",
        "AUTOMOTIVE" => "30",
        _ => "1",
    }
}

pub fn companion_platform_id([os, browser, _]: &[String; 3]) -> u8 {
    match browser.as_str() {
        "Chrome" => 1,
        "Edge" => 2,
        "Firefox" => 3,
        "IE" => 4,
        "Opera" => 5,
        "Safari" => 6,
        "Desktop" if os == "Windows" => 8,
        "Desktop" => 7,
        _ => 9,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCodePlatform {
    pub id: String,
    pub display: String,
}

const PAIRING_CODE_OS: &[&str] = &["Mac OS", "Windows", "Ubuntu"];
const KNOWN_WEB_BROWSERS: &[&str] = &["Chrome", "Edge", "Firefox", "IE", "Opera", "Safari"];

/// Mirrors `getPairingCodePlatform` in `lib/Utils/companion-reg-client-utils.js`.
pub fn get_pairing_code_platform(browser: &[String; 3]) -> PairingCodePlatform {
    let os = browser[0].as_str();
    let browser_name = browser[1].as_str();
    if browser_name.to_ascii_lowercase().contains("android") {
        return PairingCodePlatform {
            id: companion_platform_id(browser).to_string(),
            display: format!("{browser_name} ({os})"),
        };
    }
    let name = if browser_name == "Desktop" || KNOWN_WEB_BROWSERS.contains(&browser_name) {
        browser_name
    } else {
        "Chrome"
    };
    let known_os = if PAIRING_CODE_OS.contains(&os) {
        os
    } else {
        "Mac OS"
    };
    let normalized = [known_os.to_string(), name.to_string(), browser[2].clone()];
    PairingCodePlatform {
        id: companion_platform_id(&normalized).to_string(),
        display: format!("{name} ({known_os})"),
    }
}


pub const APP_NAME: &str = "Windows Privacy Guard";
pub const APP_VERSION: &str = "2.0.0";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Hive {
    Hklm,
    Hkcu,
}

impl Hive {
    pub const fn prefix(self) -> &'static str {
        match self {
            Hive::Hklm => "HKLM:\\",
            Hive::Hkcu => "HKCU:\\",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegRule {
    pub hive: Hive,
    pub path: &'static str,
    pub name: &'static str,
    pub value: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ServiceStart {
    Disabled,
    Manual,
    Automatic,
}

impl ServiceStart {
    pub const fn as_str(self) -> &'static str {
        match self {
            ServiceStart::Disabled => "Disabled",
            ServiceStart::Manual => "Manual",
            ServiceStart::Automatic => "Automatic",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Telemetry,
    Tracking,
    Advertising,
    Cortana,
    Location,
    Bloatware,
    Services,
    WindowsUpdate,
    OneDrive,
    WindowsHello,
    Feedback,
}

impl Action {
    pub const ALL: [Action; 11] = [
        Action::Telemetry,
        Action::Tracking,
        Action::Advertising,
        Action::Cortana,
        Action::Location,
        Action::Bloatware,
        Action::Services,
        Action::WindowsUpdate,
        Action::OneDrive,
        Action::WindowsHello,
        Action::Feedback,
    ];

    pub const fn index(self) -> usize {
        match self {
            Action::Telemetry => 0,
            Action::Tracking => 1,
            Action::Advertising => 2,
            Action::Cortana => 3,
            Action::Location => 4,
            Action::Bloatware => 5,
            Action::Services => 6,
            Action::WindowsUpdate => 7,
            Action::OneDrive => 8,
            Action::WindowsHello => 9,
            Action::Feedback => 10,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Action::Telemetry => "Telemetry & Data Collection",
            Action::Tracking => "Tracking & Monitoring",
            Action::Advertising => "Advertising & Personalization",
            Action::Cortana => "Cortana & Voice Data",
            Action::Location => "Location Services",
            Action::Bloatware => "Microsoft Bloatware",
            Action::Services => "Microsoft Services",
            Action::WindowsUpdate => "Windows Update Telemetry",
            Action::OneDrive => "OneDrive Sync",
            Action::WindowsHello => "Windows Hello",
            Action::Feedback => "Feedback Hub",
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub const fn description(self) -> &'static str {
        match self {
            Action::Telemetry => "Limit telemetry, CEIP, and tailored experiences",
            Action::Tracking => "Disable activity history and web search tracking",
            Action::Advertising => "Disable advertising ID and consumer suggestions",
            Action::Cortana => "Disable Cortana / assistant search policies",
            Action::Location => "Disable location services policies",
            Action::Bloatware => "Remove common Microsoft consumer AppX apps",
            Action::Services => "Disable DiagTrack and Xbox telemetry services",
            Action::WindowsUpdate => "Limit driver/metadata network pulls (updates stay on)",
            Action::OneDrive => "Disable OneDrive file sync policy",
            Action::WindowsHello => "Disable biometrics (breaks Hello sign-in)",
            Action::Feedback => "Disable feedback notifications / SIUF",
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub const fn cli_flag(self) -> &'static str {
        match self {
            Action::Telemetry => "--telemetry",
            Action::Tracking => "--tracking",
            Action::Advertising => "--advertising",
            Action::Cortana => "--cortana",
            Action::Location => "--location",
            Action::Bloatware => "--bloatware",
            Action::Services => "--services",
            Action::WindowsUpdate => "--windows-update",
            Action::OneDrive => "--onedrive",
            Action::WindowsHello => "--windows-hello",
            Action::Feedback => "--feedback",
        }
    }

    pub const fn config_key(self) -> &'static str {
        match self {
            Action::Telemetry => "telemetry_data_collection",
            Action::Tracking => "tracking_monitoring",
            Action::Advertising => "advertising_personalization",
            Action::Cortana => "cortana_voice_data",
            Action::Location => "location_services",
            Action::Bloatware => "microsoft_bloatware",
            Action::Services => "microsoft_services",
            Action::WindowsUpdate => "windows_update_telemetry",
            Action::OneDrive => "onedrive_sync",
            Action::WindowsHello => "windows_hello",
            Action::Feedback => "feedback_hub",
        }
    }

    pub const fn reg_rules(self) -> &'static [RegRule] {
        match self {
            Action::Telemetry => TELEMETRY_RULES,
            Action::Tracking => TRACKING_RULES,
            Action::Advertising => ADVERTISING_RULES,
            Action::Cortana => CORTANA_RULES,
            Action::Location => LOCATION_RULES,
            Action::Bloatware => &[],
            Action::Services => &[],
            Action::WindowsUpdate => WINDOWS_UPDATE_RULES,
            Action::OneDrive => ONEDRIVE_RULES,
            Action::WindowsHello => WINDOWS_HELLO_RULES,
            Action::Feedback => FEEDBACK_RULES,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Level {
    Conservative,
    Recommended,
    Aggressive,
    Custom,
}

impl Level {
    pub const fn as_str(self) -> &'static str {
        match self {
            Level::Conservative => "conservative",
            Level::Recommended => "recommended",
            Level::Aggressive => "aggressive",
            Level::Custom => "custom",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "conservative" => Some(Level::Conservative),
            "recommended" => Some(Level::Recommended),
            "aggressive" => Some(Level::Aggressive),
            "custom" => Some(Level::Custom),
            _ => None,
        }
    }

    pub const fn preset_actions(self) -> &'static [Action] {
        match self {
            Level::Conservative => &[
                Action::Telemetry,
                Action::Advertising,
                Action::Location,
                Action::Feedback,
            ],
            Level::Recommended => &[
                Action::Telemetry,
                Action::Tracking,
                Action::Advertising,
                Action::Location,
                Action::Services,
                Action::Feedback,
            ],
            Level::Aggressive => &Action::ALL,
            Level::Custom => &[],
        }
    }
}

pub const TELEMETRY_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
        name: "AllowTelemetry",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "AllowTelemetry",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "DoNotShowFeedbackNotifications",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
        name: "AllowDeviceNameInTelemetry",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "AllowDeviceNameInTelemetry",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\Windows Error Reporting",
        name: "Disabled",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\SQMClient\Windows",
        name: "CEIPEnable",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        name: "TailoredExperiencesWithDiagnosticDataEnabled",
        value: 0,
    },
];

pub const TRACKING_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "EnableActivityFeed",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "PublishUserActivities",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "UploadUserActivities",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "AllowSearchToUseLocation",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "DisableWebSearch",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "ConnectedSearchUseWeb",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Speech",
        name: "AllowSpeechModelUpdate",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        name: "Start_TrackProgs",
        value: 0,
    },
];

pub const ADVERTISING_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo",
        name: "DisabledByGroupPolicy",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        name: "Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        name: "Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        name: "DisableWindowsConsumerFeatures",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        name: "DisableCloudOptimizedContent",
        value: 1,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SubscribedContent-338388Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SubscribedContent-338389Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SystemPaneSuggestionsEnabled",
        value: 0,
    },
];

pub const CORTANA_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "AllowCortana",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "AllowCortanaAboveLock",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "DisableWebSearch",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Speech",
        name: "AllowSpeechModelUpdate",
        value: 0,
    },
];

pub const LOCATION_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors",
        name: "DisableLocation",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors",
        name: "DisableLocationScripting",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors",
        name: "DisableWindowsLocationProvider",
        value: 1,
    },
];

pub const WINDOWS_UPDATE_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
        name: "ExcludeWUDriversInQualityUpdate",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Device Metadata",
        name: "PreventDeviceMetadataFromNetwork",
        value: 1,
    },
];

pub const ONEDRIVE_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\OneDrive",
        name: "DisableFileSyncNGSC",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\OneDrive",
        name: "DisableFileSync",
        value: 1,
    },
];

pub const WINDOWS_HELLO_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Biometrics",
        name: "Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Biometrics",
        name: "Enabled",
        value: 0,
    },
];

pub const FEEDBACK_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "DoNotShowFeedbackNotifications",
        value: 1,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Siuf\Rules",
        name: "NumberOfSIUFInPeriod",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Siuf\Rules",
        name: "PeriodInDays",
        value: 0,
    },
];

pub const RESTORE_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
        name: "AllowTelemetry",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "AllowTelemetry",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "DoNotShowFeedbackNotifications",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo",
        name: "DisabledByGroupPolicy",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        name: "Enabled",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors",
        name: "DisableLocation",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "AllowCortana",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "DisableWebSearch",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "EnableActivityFeed",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "PublishUserActivities",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "UploadUserActivities",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\OneDrive",
        name: "DisableFileSyncNGSC",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Biometrics",
        name: "Enabled",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Biometrics",
        name: "Enabled",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\Windows Error Reporting",
        name: "Disabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        name: "DisableWindowsConsumerFeatures",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
        name: "ExcludeWUDriversInQualityUpdate",
        value: 0,
    },
];

// WSearch is intentionally excluded so Windows Start/search keep working.
pub const SAFE_SERVICES: &[&str] = &[
    "DiagTrack",
    "dmwappushservice",
    "XblAuthManager",
    "XblGameSave",
    "XboxGipSvc",
    "XboxNetApiSvc",
];

// WerSvc helps crash diagnostics; only disabled in aggressive/all mode.
pub const AGGRESSIVE_EXTRA_SERVICES: &[&str] = &["WerSvc"];

pub const RESTORE_SERVICES: &[&str] = &[
    "DiagTrack",
    "dmwappushservice",
    "WerSvc",
    "XblAuthManager",
    "XblGameSave",
    "XboxGipSvc",
    "XboxNetApiSvc",
];

// Consumer AppX targets only (excludes Camera, Sticky Notes, and system stubs).
#[cfg_attr(not(windows), allow(dead_code))]
pub const BLOAT_TARGETS: &[&str] = &[
    "Microsoft.BingNews",
    "Microsoft.BingWeather",
    "Microsoft.BingSearch",
    "Microsoft.GetHelp",
    "Microsoft.Getstarted",
    "Microsoft.MicrosoftOfficeHub",
    "Microsoft.MicrosoftSolitaireCollection",
    "Microsoft.MixedReality.Portal",
    "Microsoft.People",
    "Microsoft.SkypeApp",
    "Microsoft.Todos",
    "Microsoft.WindowsMaps",
    "Microsoft.Xbox.TCUI",
    "Microsoft.XboxApp",
    "Microsoft.XboxGameOverlay",
    "Microsoft.XboxGamingOverlay",
    "Microsoft.XboxIdentityProvider",
    "Microsoft.XboxSpeechToTextOverlay",
    "Microsoft.GamingApp",
    "Microsoft.YourPhone",
    "Microsoft.ZuneMusic",
    "Microsoft.ZuneVideo",
    "Microsoft.Clipchamp",
    "MicrosoftTeams",
    "Clipchamp.Clipchamp",
    "MicrosoftCorporationII.MicrosoftFamily",
    "MicrosoftCorporationII.QuickAssist",
];

pub const APP_NAME: &str = "Windows Privacy Guard";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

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

    pub fn parse_prefixed(full: &str) -> Option<(Hive, &str)> {
        if let Some(rest) = full.strip_prefix("HKLM:\\") {
            Some((Hive::Hklm, rest))
        } else if let Some(rest) = full.strip_prefix("HKCU:\\") {
            Some((Hive::Hkcu, rest))
        } else {
            None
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
    AiCopilot,
    Edge,
    Cortana,
    Location,
    ScheduledTasks,
    NetworkSecurity,
    Bloatware,
    Services,
    WindowsUpdate,
    OneDrive,
    WindowsHello,
    Feedback,
}

impl Action {
    pub const COUNT: usize = 15;

    pub const ALL: [Action; Self::COUNT] = [
        Action::Telemetry,
        Action::Tracking,
        Action::Advertising,
        Action::AiCopilot,
        Action::Edge,
        Action::Cortana,
        Action::Location,
        Action::ScheduledTasks,
        Action::NetworkSecurity,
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
            Action::AiCopilot => 3,
            Action::Edge => 4,
            Action::Cortana => 5,
            Action::Location => 6,
            Action::ScheduledTasks => 7,
            Action::NetworkSecurity => 8,
            Action::Bloatware => 9,
            Action::Services => 10,
            Action::WindowsUpdate => 11,
            Action::OneDrive => 12,
            Action::WindowsHello => 13,
            Action::Feedback => 14,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Action::Telemetry => "Telemetry & Data Collection",
            Action::Tracking => "Tracking & Monitoring",
            Action::Advertising => "Advertising & Personalization",
            Action::AiCopilot => "Copilot & Windows AI",
            Action::Edge => "Edge & Browser Telemetry",
            Action::Cortana => "Cortana & Voice Data",
            Action::Location => "Location Services",
            Action::ScheduledTasks => "Telemetry Scheduled Tasks",
            Action::NetworkSecurity => "Network & Security Hardening",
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
            Action::Telemetry => "Limit telemetry, CEIP, dumps, handwriting & WER sharing",
            Action::Tracking => "Disable activity feed, clipboard sync, typing & search tracking",
            Action::Advertising => "Disable ad ID, Spotlight, suggested apps & Explorer ads",
            Action::AiCopilot => "Disable Windows Recall, Copilot, Click to Do & Bing search",
            Action::Edge => "Disable Edge telemetry, sidebar, shopping & enable Strict tracking block",
            Action::Cortana => "Disable Cortana / assistant search policies",
            Action::Location => "Disable location services policies",
            Action::ScheduledTasks => "Disable Compatibility Appraiser, CEIP & diagnostic tasks",
            Action::NetworkSecurity => "Disable LLMNR, mDNS, WPAD, AutoRun, P2P updates; enable Defender PUA",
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
            Action::AiCopilot => "--ai-copilot",
            Action::Edge => "--edge",
            Action::Cortana => "--cortana",
            Action::Location => "--location",
            Action::ScheduledTasks => "--tasks",
            Action::NetworkSecurity => "--network-security",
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
            Action::AiCopilot => "copilot_windows_ai",
            Action::Edge => "edge_browser_telemetry",
            Action::Cortana => "cortana_voice_data",
            Action::Location => "location_services",
            Action::ScheduledTasks => "telemetry_scheduled_tasks",
            Action::NetworkSecurity => "network_security_hardening",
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
            Action::AiCopilot => AI_COPILOT_RULES,
            Action::Edge => EDGE_RULES,
            Action::Cortana => CORTANA_RULES,
            Action::Location => LOCATION_RULES,
            Action::ScheduledTasks => &[],
            Action::NetworkSecurity => NETWORK_SECURITY_RULES,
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
                Action::AiCopilot,
                Action::Location,
                Action::Feedback,
            ],
            Level::Recommended => &[
                Action::Telemetry,
                Action::Tracking,
                Action::Advertising,
                Action::AiCopilot,
                Action::Edge,
                Action::Location,
                Action::ScheduledTasks,
                Action::NetworkSecurity,
                Action::Services,
                Action::Feedback,
            ],
            Level::Aggressive => &Action::ALL,
            Level::Custom => &[],
        }
    }
}

/// Allowlist gate so registry backup rollback can never modify unmanaged keys.
pub fn is_managed_reg_entry(hive: Hive, path: &str, name: &str) -> bool {
    for action in Action::ALL {
        for rule in action.reg_rules() {
            if rule.hive == hive
                && rule.path.eq_ignore_ascii_case(path)
                && rule.name.eq_ignore_ascii_case(name)
            {
                return true;
            }
        }
    }
    for rule in RESTORE_RULES {
        if rule.hive == hive
            && rule.path.eq_ignore_ascii_case(path)
            && rule.name.eq_ignore_ascii_case(name)
        {
            return true;
        }
    }
    false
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
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "LimitDiagnosticLogCollection",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "LimitDumpCollection",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "DisableOneSettingsDownloads",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\Windows Error Reporting",
        name: "Disabled",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\Windows Error Reporting",
        name: "DoNotSendAdditionalData",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\SQMClient\Windows",
        name: "CEIPEnable",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\TabletPC",
        name: "PreventHandwritingDataSharing",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\TabletPC",
        name: "PreventHandwritingErrorReports",
        value: 1,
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
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "AllowClipboardHistory",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "AllowCrossDeviceClipboard",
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
        path: r"Software\Microsoft\InputPersonalization",
        name: "RestrictImplicitInkCollection",
        value: 1,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\InputPersonalization",
        name: "RestrictImplicitTextCollection",
        value: 1,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Input\TIPC",
        name: "Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        name: "Start_TrackProgs",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        name: "Start_TrackDocs",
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
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        name: "DisableSoftLanding",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        name: "DisableWindowsSpotlightFeatures",
        value: 1,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SilentInstalledAppsEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SubscribedContent-310093Enabled",
        value: 0,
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
        name: "SubscribedContent-338393Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SubscribedContent-353694Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SubscribedContent-353696Enabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SystemPaneSuggestionsEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        name: "ShowSyncProviderNotifications",
        value: 0,
    },
];

pub const AI_COPILOT_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "AllowRecallEnablement",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableAIDataAnalysis",
        value: 1,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableAIDataAnalysis",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableClickToDo",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot",
        name: "TurnOffWindowsCopilot",
        value: 1,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Policies\Microsoft\Windows\WindowsCopilot",
        name: "TurnOffWindowsCopilot",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "EnableDynamicContentInWSB",
        value: 0,
    },
];

pub const EDGE_RULES: &[RegRule] = &[
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "DiagnosticData",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "PersonalizationReportingEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "HubsSidebarEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "UserFeedbackAllowed",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "ShowRecommendationsEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "SpotlightExperiencesAndRecommendationsEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "EdgeShoppingAssistantEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "TyposquattingCheckerEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "SearchSuggestEnabled",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "ConfigureDoNotTrack",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "TrackingPrevention",
        value: 3,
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

pub const NETWORK_SECURITY_RULES: &[RegRule] = &[
    // Block LLMNR multicast name resolution (prevents local-network Responder credential capture).
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        name: "EnableMulticast",
        value: 0,
    },
    // Reduce local network mDNS broadcasts/fingerprinting.
    RegRule {
        hive: Hive::Hklm,
        path: r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        name: "EnableMDNS",
        value: 0,
    },
    // Disable automatic WPAD proxy discovery (prevents rogue proxy MITM on untrusted Wi-Fi).
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad",
        name: "WpadOverride",
        value: 1,
    },
    // Enable Windows Defender Potentially Unwanted Application (adware/spyware) blocking.
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows Defender",
        name: "PUAProtection",
        value: 1,
    },
    // Disable Remote Assistance invitations.
    RegRule {
        hive: Hive::Hklm,
        path: r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
        name: "fAllowToGetHelp",
        value: 0,
    },
    // Disable AutoRun on all drive types (0xFF = 255).
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        name: "NoDriveTypeAutoRun",
        value: 255,
    },
    // Disable Windows Update Delivery Optimization peer-to-peer sharing (HTTP-only from Microsoft).
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        name: "DODownloadMode",
        value: 0,
    },
    // Disable Wi-Fi Sense / Hotspot Reporting.
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config",
        name: "AutoConnectAllowedOEM",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowWiFiHotSpotReporting",
        name: "value",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowAutoConnectToWiFiSenseHotspots",
        name: "value",
        value: 0,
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
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "LimitDiagnosticLogCollection",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "LimitDumpCollection",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "DisableOneSettingsDownloads",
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
        path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "EnableDynamicContentInWSB",
        value: 1,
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
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "AllowClipboardHistory",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\System",
        name: "AllowCrossDeviceClipboard",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "AllowRecallEnablement",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableAIDataAnalysis",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableAIDataAnalysis",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableClickToDo",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot",
        name: "TurnOffWindowsCopilot",
        value: 0,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Policies\Microsoft\Windows\WindowsCopilot",
        name: "TurnOffWindowsCopilot",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "DiagnosticData",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "HubsSidebarEnabled",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Edge",
        name: "TrackingPrevention",
        value: 2,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        name: "EnableMulticast",
        value: 1,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        name: "EnableMDNS",
        value: 1,
    },
    RegRule {
        hive: Hive::Hkcu,
        path: r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad",
        name: "WpadOverride",
        value: 0,
    },
    RegRule {
        hive: Hive::Hklm,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        name: "DODownloadMode",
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
        path: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
        name: "DisableWindowsSpotlightFeatures",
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

pub const PRIMARY_TELEMETRY_TASK: &str =
    r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser";

pub const TELEMETRY_TASKS: &[&str] = &[
    r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
    r"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
    r"\Microsoft\Windows\Application Experience\StartupAppTask",
    r"\Microsoft\Windows\Application Experience\PcaPatchDbTask",
    r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
    r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
    r"\Microsoft\Windows\Autochk\Proxy",
    r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
    r"\Microsoft\Windows\Feedback\Siuf\DmClient",
    r"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload",
    r"\Microsoft\Windows\Maps\MapsToastTask",
    r"\Microsoft\Windows\Maps\MapsUpdateTask",
    r"\Microsoft\Windows\PI\Sqm-Tasks",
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

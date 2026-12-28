// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 NetBee OS Contributors
// Clean-room NetBee OS blocked-service metadata & Lucide category icon mapping.
(function (window) {
  'use strict';
  var Hive = (window.Hive = window.Hive || {});

  Hive.serviceGroupIcons = {
    ai: 'sparkles',
    cdn: 'cloud',
    dating: 'heart',
    gambling: 'dice-5',
    gaming: 'gamepad-2',
    hosting: 'hard-drive',
    messenger: 'message-circle',
    privacy: 'shield',
    shopping: 'shopping-bag',
    social_network: 'share-2',
    software: 'package',
    streaming: 'tv'
  };

  Hive.serviceCatalog = [
    {
      "id": "4chan",
      "name": "4chan",
      "group": "social_network"
    },
    {
      "id": "500px",
      "name": "500px",
      "group": "social_network"
    },
    {
      "id": "9gag",
      "name": "9GAG",
      "group": "social_network"
    },
    {
      "id": "activision_blizzard",
      "name": "Activision Blizzard",
      "group": "gaming"
    },
    {
      "id": "aliexpress",
      "name": "AliExpress",
      "group": "shopping"
    },
    {
      "id": "amazon",
      "name": "Amazon",
      "group": "shopping"
    },
    {
      "id": "amazon_streaming",
      "name": "Amazon Streaming",
      "group": "streaming"
    },
    {
      "id": "amino",
      "name": "Amino",
      "group": "social_network"
    },
    {
      "id": "apple_streaming",
      "name": "Apple Streaming",
      "group": "streaming"
    },
    {
      "id": "battle_net",
      "name": "Battle.net",
      "group": "gaming"
    },
    {
      "id": "betano",
      "name": "Betano",
      "group": "gambling"
    },
    {
      "id": "betfair",
      "name": "Betfair",
      "group": "gambling"
    },
    {
      "id": "betway",
      "name": "Betway",
      "group": "gambling"
    },
    {
      "id": "bigo_live",
      "name": "Bigo Live",
      "group": "streaming"
    },
    {
      "id": "bilibili",
      "name": "Bilibili",
      "group": "streaming"
    },
    {
      "id": "blaze",
      "name": "Blaze",
      "group": "gambling"
    },
    {
      "id": "blizzard_entertainment",
      "name": "Blizzard Entertainment",
      "group": "gaming"
    },
    {
      "id": "bluesky",
      "name": "Bluesky",
      "group": "social_network"
    },
    {
      "id": "box",
      "name": "Box",
      "group": "hosting"
    },
    {
      "id": "canais_globo",
      "name": "Canais Globo",
      "group": "streaming"
    },
    {
      "id": "chatgpt",
      "name": "ChatGPT",
      "group": "ai"
    },
    {
      "id": "claro",
      "name": "Claro",
      "group": "streaming"
    },
    {
      "id": "claude",
      "name": "Claude",
      "group": "ai"
    },
    {
      "id": "cloudflare",
      "name": "Cloudflare",
      "group": "cdn"
    },
    {
      "id": "clubhouse",
      "name": "Clubhouse",
      "group": "social_network"
    },
    {
      "id": "coolapk",
      "name": "CoolApk",
      "group": "shopping"
    },
    {
      "id": "copilot",
      "name": "Copilot",
      "group": "ai"
    },
    {
      "id": "crunchyroll",
      "name": "Crunchyroll",
      "group": "streaming"
    },
    {
      "id": "dailymotion",
      "name": "Dailymotion",
      "group": "streaming"
    },
    {
      "id": "deepseek",
      "name": "DeepSeek",
      "group": "ai"
    },
    {
      "id": "deezer",
      "name": "Deezer",
      "group": "streaming"
    },
    {
      "id": "directvgo",
      "name": "DirecTV Go",
      "group": "streaming"
    },
    {
      "id": "discord",
      "name": "Discord",
      "group": "social_network"
    },
    {
      "id": "discoveryplus",
      "name": "Discovery+",
      "group": "streaming"
    },
    {
      "id": "disneyplus",
      "name": "Disney+",
      "group": "streaming"
    },
    {
      "id": "dola",
      "name": "Dola",
      "group": "ai"
    },
    {
      "id": "douban",
      "name": "Douban",
      "group": "social_network"
    },
    {
      "id": "dropbox",
      "name": "Dropbox",
      "group": "hosting"
    },
    {
      "id": "ebay",
      "name": "eBay",
      "group": "shopping"
    },
    {
      "id": "electronic_arts",
      "name": "Electronic Arts",
      "group": "gaming"
    },
    {
      "id": "epic_games",
      "name": "Epic Games",
      "group": "gaming"
    },
    {
      "id": "espn",
      "name": "ESPN",
      "group": "streaming"
    },
    {
      "id": "facebook",
      "name": "Facebook",
      "group": "social_network"
    },
    {
      "id": "fdj_united",
      "name": "FDJ United",
      "group": "gambling"
    },
    {
      "id": "fifa",
      "name": "FIFA",
      "group": "streaming"
    },
    {
      "id": "flickr",
      "name": "Flickr",
      "group": "ai"
    },
    {
      "id": "globoplay",
      "name": "Globoplay",
      "group": "streaming"
    },
    {
      "id": "gog",
      "name": "GOG",
      "group": "hosting"
    },
    {
      "id": "gemini",
      "name": "Google Gemini",
      "group": "gaming"
    },
    {
      "id": "playstore",
      "name": "Google Play Store",
      "group": "gaming"
    },
    {
      "id": "grindr",
      "name": "Grindr",
      "group": "dating"
    },
    {
      "id": "grok",
      "name": "Grok",
      "group": "ai"
    },
    {
      "id": "hbomax",
      "name": "HBO Max",
      "group": "streaming"
    },
    {
      "id": "hulu",
      "name": "Hulu",
      "group": "streaming"
    },
    {
      "id": "icloud_private_relay",
      "name": "iCloud Private Relay",
      "group": "privacy"
    },
    {
      "id": "iheartradio",
      "name": "iHeartRadio",
      "group": "streaming"
    },
    {
      "id": "imgur",
      "name": "Imgur",
      "group": "hosting"
    },
    {
      "id": "instagram",
      "name": "Instagram",
      "group": "social_network"
    },
    {
      "id": "io_interactive",
      "name": "IO Interactive",
      "group": "gaming"
    },
    {
      "id": "iqiyi",
      "name": "iQIYI",
      "group": "streaming"
    },
    {
      "id": "kakaotalk",
      "name": "KakaoTalk",
      "group": "messenger"
    },
    {
      "id": "kik",
      "name": "Kik",
      "group": "messenger"
    },
    {
      "id": "kook",
      "name": "KOOK",
      "group": "social_network"
    },
    {
      "id": "lazada",
      "name": "Lazada",
      "group": "shopping"
    },
    {
      "id": "leagueoflegends",
      "name": "League of Legends",
      "group": "gaming"
    },
    {
      "id": "line",
      "name": "LINE",
      "group": "social_network"
    },
    {
      "id": "linkedin",
      "name": "LinkedIn",
      "group": "social_network"
    },
    {
      "id": "lionsgateplus",
      "name": "Lionsgate+",
      "group": "streaming"
    },
    {
      "id": "looke",
      "name": "Looke",
      "group": "streaming"
    },
    {
      "id": "mail_ru",
      "name": "Mail.ru",
      "group": "social_network"
    },
    {
      "id": "manus",
      "name": "Manus",
      "group": "ai"
    },
    {
      "id": "mastodon",
      "name": "Mastodon",
      "group": "social_network"
    },
    {
      "id": "max",
      "name": "MAX",
      "group": "messenger"
    },
    {
      "id": "mercado_libre",
      "name": "Mercado Libre",
      "group": "shopping"
    },
    {
      "id": "meta_ai",
      "name": "Meta AI",
      "group": "ai"
    },
    {
      "id": "microsoft_teams",
      "name": "Microsoft Teams",
      "group": "messenger"
    },
    {
      "id": "minecraft",
      "name": "Minecraft",
      "group": "gaming"
    },
    {
      "id": "nebula",
      "name": "Nebula",
      "group": "streaming"
    },
    {
      "id": "netflix",
      "name": "Netflix",
      "group": "streaming"
    },
    {
      "id": "nintendo",
      "name": "Nintendo",
      "group": "gaming"
    },
    {
      "id": "nvidia",
      "name": "Nvidia",
      "group": "software"
    },
    {
      "id": "odysee",
      "name": "Odysee",
      "group": "social_network"
    },
    {
      "id": "ok",
      "name": "OK.ru",
      "group": "social_network"
    },
    {
      "id": "olvid",
      "name": "Olvid",
      "group": "messenger"
    },
    {
      "id": "onlyfans",
      "name": "OnlyFans",
      "group": "social_network"
    },
    {
      "id": "origin",
      "name": "Origin",
      "group": "gaming"
    },
    {
      "id": "paramountplus",
      "name": "Paramount Plus",
      "group": "streaming"
    },
    {
      "id": "peacock_tv",
      "name": "Peacock TV",
      "group": "streaming"
    },
    {
      "id": "perplexity",
      "name": "Perplexity",
      "group": "ai"
    },
    {
      "id": "pinterest",
      "name": "Pinterest",
      "group": "social_network"
    },
    {
      "id": "playstation",
      "name": "PlayStation",
      "group": "software"
    },
    {
      "id": "plenty_of_fish",
      "name": "Plenty of Fish",
      "group": "dating"
    },
    {
      "id": "plex",
      "name": "Plex",
      "group": "streaming"
    },
    {
      "id": "pluto_tv",
      "name": "Pluto TV",
      "group": "streaming"
    },
    {
      "id": "privacy",
      "name": "Privacy",
      "group": "privacy"
    },
    {
      "id": "proton",
      "name": "Proton",
      "group": "privacy"
    },
    {
      "id": "qq",
      "name": "QQ",
      "group": "streaming"
    },
    {
      "id": "questionai",
      "name": "QuestionAI",
      "group": "ai"
    },
    {
      "id": "qwen",
      "name": "Qwen",
      "group": "ai"
    },
    {
      "id": "rakuten_viki",
      "name": "Rakuten Viki",
      "group": "streaming"
    },
    {
      "id": "reddit",
      "name": "Reddit",
      "group": "social_network"
    },
    {
      "id": "riot_games",
      "name": "Riot Games",
      "group": "gaming"
    },
    {
      "id": "roblox",
      "name": "Roblox",
      "group": "gaming"
    },
    {
      "id": "rockstar_games",
      "name": "Rockstar Games",
      "group": "gaming"
    },
    {
      "id": "samsung_tv_plus",
      "name": "Samsung TV Plus",
      "group": "streaming"
    },
    {
      "id": "shein",
      "name": "Shein",
      "group": "shopping"
    },
    {
      "id": "shell_shockers",
      "name": "Shell Shockers",
      "group": "gaming"
    },
    {
      "id": "shopee",
      "name": "Shopee",
      "group": "shopping"
    },
    {
      "id": "signal",
      "name": "Signal",
      "group": "messenger"
    },
    {
      "id": "skype",
      "name": "Skype",
      "group": "messenger"
    },
    {
      "id": "slack",
      "name": "Slack",
      "group": "messenger"
    },
    {
      "id": "snapchat",
      "name": "Snapchat",
      "group": "social_network"
    },
    {
      "id": "soundcloud",
      "name": "SoundCloud",
      "group": "streaming"
    },
    {
      "id": "spotify",
      "name": "Spotify",
      "group": "streaming"
    },
    {
      "id": "spotify_video",
      "name": "Spotify Video",
      "group": "streaming"
    },
    {
      "id": "steam",
      "name": "Steam",
      "group": "gaming"
    },
    {
      "id": "telegram",
      "name": "Telegram (Web)",
      "group": "messenger"
    },
    {
      "id": "temu",
      "name": "Temu",
      "group": "shopping"
    },
    {
      "id": "tidal",
      "name": "Tidal",
      "group": "streaming"
    },
    {
      "id": "tiktok",
      "name": "TikTok",
      "group": "social_network"
    },
    {
      "id": "tinder",
      "name": "Tinder",
      "group": "dating"
    },
    {
      "id": "tumblr",
      "name": "Tumblr",
      "group": "social_network"
    },
    {
      "id": "twitch",
      "name": "Twitch",
      "group": "social_network"
    },
    {
      "id": "ubisoft",
      "name": "Ubisoft",
      "group": "gaming"
    },
    {
      "id": "valorant",
      "name": "Valorant",
      "group": "gaming"
    },
    {
      "id": "viber",
      "name": "Viber",
      "group": "messenger"
    },
    {
      "id": "vimeo",
      "name": "Vimeo",
      "group": "streaming"
    },
    {
      "id": "vivo_play",
      "name": "Vivo Play",
      "group": "streaming"
    },
    {
      "id": "vk",
      "name": "VK.com",
      "group": "social_network"
    },
    {
      "id": "voot",
      "name": "Voot",
      "group": "streaming"
    },
    {
      "id": "wargaming",
      "name": "Wargaming",
      "group": "gaming"
    },
    {
      "id": "warnerbrosgames",
      "name": "Warner Bros. Games",
      "group": "gaming"
    },
    {
      "id": "wechat",
      "name": "WeChat",
      "group": "messenger"
    },
    {
      "id": "weibo",
      "name": "Weibo",
      "group": "streaming"
    },
    {
      "id": "whatsapp",
      "name": "WhatsApp",
      "group": "messenger"
    },
    {
      "id": "wizz",
      "name": "Wizz",
      "group": "streaming"
    },
    {
      "id": "twitter",
      "name": "X (formerly Twitter)",
      "group": "dating"
    },
    {
      "id": "xboxlive",
      "name": "Xbox Live",
      "group": "gaming"
    },
    {
      "id": "xiaohongshu",
      "name": "Xiaohongshu",
      "group": "shopping"
    },
    {
      "id": "youtube",
      "name": "YouTube",
      "group": "streaming"
    },
    {
      "id": "yy",
      "name": "YY",
      "group": "streaming"
    },
    {
      "id": "zhihu",
      "name": "Zhihu",
      "group": "social_network"
    }
  ];
})(window);

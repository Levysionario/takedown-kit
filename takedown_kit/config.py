MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 13; SM-S918B) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Mobile Safari/537.36"
)

SECOND_LEVEL_TLDS = {
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.sy", "net.sy", "org.sy", "gov.sy",
    "co.uk", "org.uk", "com.mx", "com.ar", "com.au", "co.jp",
    "com.tr", "com.cn", "co.kr", "co.za"
}

SHARED_HOSTING_SUFFIXES = {
    "pages.dev", "workers.dev", "blogspot.com", "github.io",
    "vercel.app", "netlify.app", "onrender.com", "herokuapp.com",
    "firebaseapp.com", "web.app", "weebly.com", "wixsite.com",
    "000webhostapp.com", "duckdns.org", "no-ip.org", "trycloudflare.com"
}

CDN_ASNS = {
    "13335": "Cloudflare",
    "209242": "Cloudflare",
    "54113": "Fastly",
    "20940": "Akamai",
    "16509": "Amazon CloudFront/AWS",
    "15169": "Google"
}

# Domínios legítimos de plataformas, CDNs e redes sociais ignorados no pivoting ativo
BENIGN_ROOT_DOMAINS = {
    "google.com", "gstatic.com", "googleapis.com", "googleusercontent.com",
    "googletagmanager.com", "google-analytics.com", "doubleclick.net",
    "blogger.com", "blogblog.com",
    "cloudflare.com", "cloudflareinsights.com", "cdnjs.cloudflare.com",
    "cloudfront.net", "amazonaws.com",
    "jsdelivr.net", "unpkg.com", "jquery.com", "bootstrapcdn.com",
    "w3.org", "schema.org", "sentry.io", "histats.com",
    "facebook.com", "instagram.com", "twitter.com", "x.com",
    "whatsapp.com", "wa.me", "youtube.com", "youtu.be",
    "twitch.tv", "linkedin.com", "tiktok.com", "discord.com", "telegram.org",
    "roblox.com", "rbxcdn.com", "microsoft.com", "apple.com", "github.com"
}

BENIGN_SCRIPT_KEYWORDS = (
    "jquery", "bootstrap", "fontawesome", "gtag", "googleapis", "polyfill", "sentry", "widgets.js"
)


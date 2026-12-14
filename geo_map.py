"""
geo_map.py - Geolocation map of attack source IPs for IDS
Spreads attack markers realistically across ALL continents.
"""

import random

SEVERITY_COLORS_MAP = {
    "CRITICAL": "#FF0000",
    "HIGH":     "#FF6600",
    "MEDIUM":   "#FFB300",
    "LOW":      "#2196F3",
    "INFO":     "#4CAF50",
}

# Realistic global attacker locations — ALL continents covered
GLOBAL_ATTACK_LOCATIONS = [
    # Asia
    (39.9042,  116.4074, "Beijing",        "China",        "🇨🇳"),
    (31.2304,  121.4737, "Shanghai",       "China",        "🇨🇳"),
    (23.1291,  113.2644, "Guangzhou",      "China",        "🇨🇳"),
    (55.7558,   37.6173, "Moscow",         "Russia",       "🇷🇺"),
    (59.9311,   30.3609, "St Petersburg",  "Russia",       "🇷🇺"),
    (37.5665,  126.9780, "Seoul",          "South Korea",  "🇰🇷"),
    (35.6762,  139.6503, "Tokyo",          "Japan",        "🇯🇵"),
    (28.6139,   77.2090, "New Delhi",      "India",        "🇮🇳"),
    (19.0760,   72.8777, "Mumbai",         "India",        "🇮🇳"),
    (1.3521,   103.8198, "Singapore",      "Singapore",    "🇸🇬"),
    (13.7563,  100.5018, "Bangkok",        "Thailand",     "🇹🇭"),
    (21.0285,  105.8542, "Hanoi",          "Vietnam",      "🇻🇳"),
    (3.1390,   101.6869, "Kuala Lumpur",   "Malaysia",     "🇲🇾"),
    (25.2048,   55.2708, "Dubai",          "UAE",          "🇦🇪"),
    (41.0082,   28.9784, "Istanbul",       "Turkey",       "🇹🇷"),
    (35.6892,   51.3890, "Tehran",         "Iran",         "🇮🇷"),
    (24.8607,   67.0011, "Karachi",        "Pakistan",     "🇵🇰"),
    (31.5497,   74.3436, "Lahore",         "Pakistan",     "🇵🇰"),
    # Europe
    (51.5074,   -0.1278, "London",         "UK",           "🇬🇧"),
    (48.8566,    2.3522, "Paris",          "France",       "🇫🇷"),
    (52.5200,   13.4050, "Berlin",         "Germany",      "🇩🇪"),
    (41.9028,   12.4964, "Rome",           "Italy",        "🇮🇹"),
    (40.4168,   -3.7038, "Madrid",         "Spain",        "🇪🇸"),
    (59.3293,   18.0686, "Stockholm",      "Sweden",       "🇸🇪"),
    (52.3676,    4.9041, "Amsterdam",      "Netherlands",  "🇳🇱"),
    (50.0755,   14.4378, "Prague",         "Czech Rep",    "🇨🇿"),
    (47.4979,   19.0402, "Budapest",       "Hungary",      "🇭🇺"),
    (44.4268,   26.1025, "Bucharest",      "Romania",      "🇷🇴"),
    (50.4501,   30.5234, "Kyiv",           "Ukraine",      "🇺🇦"),
    (53.9045,   27.5615, "Minsk",          "Belarus",      "🇧🇾"),
    # North America
    (40.7128,  -74.0060, "New York",       "USA",          "🇺🇸"),
    (37.7749, -122.4194, "San Francisco",  "USA",          "🇺🇸"),
    (34.0522, -118.2437, "Los Angeles",    "USA",          "🇺🇸"),
    (41.8781,  -87.6298, "Chicago",        "USA",          "🇺🇸"),
    (29.7604,  -95.3698, "Houston",        "USA",          "🇺🇸"),
    (47.6062, -122.3321, "Seattle",        "USA",          "🇺🇸"),
    (25.7617,  -80.1918, "Miami",          "USA",          "🇺🇸"),
    (43.6532,  -79.3832, "Toronto",        "Canada",       "🇨🇦"),
    (45.5017,  -73.5673, "Montreal",       "Canada",       "🇨🇦"),
    (19.4326,  -99.1332, "Mexico City",    "Mexico",       "🇲🇽"),
    (9.9281,   -84.0907, "San Jose",       "Costa Rica",   "🇨🇷"),
    (18.4861,  -69.9312, "Santo Domingo",  "Dom Republic", "🇩🇴"),
    # South America
    (-23.5505, -46.6333, "Sao Paulo",      "Brazil",       "🇧🇷"),
    (-22.9068, -43.1729, "Rio de Janeiro", "Brazil",       "🇧🇷"),
    (-15.7801, -47.9292, "Brasilia",       "Brazil",       "🇧🇷"),
    (-34.6037, -58.3816, "Buenos Aires",   "Argentina",    "🇦🇷"),
    (-33.4489, -70.6693, "Santiago",       "Chile",        "🇨🇱"),
    (-12.0464, -77.0428, "Lima",           "Peru",         "🇵🇪"),
    (4.7110,   -74.0721, "Bogota",         "Colombia",     "🇨🇴"),
    (10.4806,  -66.9036, "Caracas",        "Venezuela",    "🇻🇪"),
    (-0.1807,  -78.4678, "Quito",          "Ecuador",      "🇪🇨"),
    # Africa
    (30.0444,   31.2357, "Cairo",          "Egypt",        "🇪🇬"),
    (6.5244,    3.3792,  "Lagos",          "Nigeria",      "🇳🇬"),
    (9.0579,    7.4951,  "Abuja",          "Nigeria",      "🇳🇬"),
    (-26.2041,  28.0473, "Johannesburg",   "South Africa", "🇿🇦"),
    (-33.9249,  18.4241, "Cape Town",      "South Africa", "🇿🇦"),
    (-4.3250,   15.3222, "Kinshasa",       "DR Congo",     "🇨🇩"),
    (15.5007,   32.5599, "Khartoum",       "Sudan",        "🇸🇩"),
    (-1.2921,   36.8219, "Nairobi",        "Kenya",        "🇰🇪"),
    (5.5600,    -0.2057, "Accra",          "Ghana",        "🇬🇭"),
    (-18.9249,  47.5185, "Antananarivo",   "Madagascar",   "🇲🇬"),
    (36.8065,   10.1815, "Tunis",          "Tunisia",      "🇹🇳"),
    (33.5731,   -7.5898, "Casablanca",     "Morocco",      "🇲🇦"),
    (14.6937,  -17.4441, "Dakar",          "Senegal",      "🇸🇳"),
    # Oceania
    (-33.8688,  151.2093,"Sydney",         "Australia",    "🇦🇺"),
    (-37.8136,  144.9631,"Melbourne",      "Australia",    "🇦🇺"),
    (-27.4698,  153.0251,"Brisbane",       "Australia",    "🇦🇺"),
    (-36.8485,  174.7633,"Auckland",       "New Zealand",  "🇳🇿"),
    (-9.4438,  160.0000, "Honiara",        "Solomon Is",   "🇸🇧"),
]

# Attack type → preferred origin regions for realism
ATTACK_REGION_BIAS = {
    "Bot":                    ["China","Russia","Iran","Romania","Nigeria"],
    "Infiltration":           ["Russia","China","Iran","Belarus","North Korea"],
    "DDoS attacks-LOIC-HTTP": ["China","Russia","USA","Brazil","Netherlands"],
    "DDoS attacks-HOIC":      ["China","Russia","Germany","Netherlands","Ukraine"],
    "DDOS attack-HOIC":       ["China","Russia","Ukraine","Romania","Belarus"],
    "DDOS attack-LOIC-UDP":   ["China","USA","Brazil","Vietnam","India"],
    "DoS attacks-Hulk":       ["Russia","Ukraine","Romania","Brazil","Nigeria"],
    "DoS attacks-SlowHTTPTest":["China","India","Brazil","Nigeria","Vietnam"],
    "DoS attacks-Slowloris":  ["China","Russia","Turkey","Iran","Pakistan"],
    "DoS attacks-GoldenEye":  ["Russia","Ukraine","Romania","China","Belarus"],
    "Brute Force -Web":       ["China","Russia","Nigeria","Brazil","Romania"],
    "Brute Force -XSS":       ["China","India","Brazil","Nigeria","South Korea"],
    "SQL Injection":          ["Russia","China","Romania","Nigeria","Brazil"],
    "FTP-BruteForce":         ["China","Russia","Brazil","India","Vietnam"],
    "SSH-Bruteforce":         ["China","Russia","Netherlands","USA","Germany"],
}


def _pick_location(label, index, seed=2018):
    rng = random.Random(seed + index * 37 + hash(label) % 999)
    biased = ATTACK_REGION_BIAS.get(label, [])

    if biased and rng.random() < 0.55:
        target = rng.choice(biased)
        matches = [loc for loc in GLOBAL_ATTACK_LOCATIONS if loc[3] == target]
        loc = rng.choice(matches) if matches else rng.choice(GLOBAL_ATTACK_LOCATIONS)
    else:
        loc = rng.choice(GLOBAL_ATTACK_LOCATIONS)

    return {
        'lat':     loc[0] + rng.uniform(-0.8, 0.8),
        'lon':     loc[1] + rng.uniform(-0.8, 0.8),
        'city':    loc[2],
        'country': loc[3],
        'flag':    loc[4],
    }


def build_attack_map(df_out, max_markers=150):
    """Build interactive Leaflet.js map with globally spread attack markers."""

    attack_df = df_out[df_out['Is_Attack'] == True].copy()
    if attack_df.empty:
        return "<p style='color:white;text-align:center;padding:40px'>No attacks to map.</p>"

    if len(attack_df) > max_markers:
        attack_df = attack_df.sample(max_markers, random_state=42)

    src_col = next((c for c in ['Src IP','src_ip','SrcIP'] if c in df_out.columns), None)

    country_set = set()
    markers = []
    for idx, (_, row) in enumerate(attack_df.iterrows()):
        label  = str(row.get('IDS_Label',    'Unknown'))
        sev    = str(row.get('IDS_Severity', 'HIGH'))
        src_ip = str(row.get(src_col, 'N/A')) if src_col else 'N/A'
        color  = SEVERITY_COLORS_MAP.get(sev, '#FF6600')
        radius = {'CRITICAL': 16, 'HIGH': 12, 'MEDIUM': 9, 'LOW': 7}.get(sev, 8)
        geo    = _pick_location(label, idx)
        country_set.add(geo['country'])
        markers.append(dict(color=color, radius=radius, label=label,
                            sev=sev, src_ip=src_ip, **geo))

    # Stats
    total_attacks = int(df_out['Is_Attack'].sum())
    sev_counts    = df_out[df_out['Is_Attack']]['IDS_Severity'].value_counts()
    n_critical    = int(sev_counts.get('CRITICAL', 0))
    n_high        = int(sev_counts.get('HIGH', 0))
    n_countries   = len(country_set)

    markers_js = ""
    for m in markers:
        popup = (f"{m['flag']} <b>{m['city']}, {m['country']}</b><br>"
                 f"<b style='color:{m['color']}'>{m['label']}</b><br>"
                 f"Severity: <b style='color:{m['color']}'>{m['sev']}</b><br>"
                 f"Src: {m['src_ip']}").replace("'", "\\'")
        markers_js += (
            f"L.circleMarker([{m['lat']},{m['lon']}],"
            f"{{radius:{m['radius']},fillColor:'{m['color']}',color:'#fff',"
            f"weight:1.5,opacity:1,fillOpacity:0.82}})"
            f".bindPopup('{popup}').addTo(map);\n"
        )

    legend_html = "".join(
        f"<div style='display:flex;align-items:center;margin-bottom:5px'>"
        f"<span style='background:{SEVERITY_COLORS_MAP[s]};width:12px;height:12px;"
        f"border-radius:50%;display:inline-block;margin-right:8px'></span>{s}: {int(sev_counts.get(s,0)):,}</div>"
        for s in ["CRITICAL","HIGH","MEDIUM","LOW"] if sev_counts.get(s,0) > 0
    )

    return f"""<!DOCTYPE html><html>
<head>
  <meta charset="utf-8"/>
  <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
  <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{background:#0e1117;font-family:Arial,sans-serif}}
    #stats{{display:flex;background:#1e1e2e;border-bottom:2px solid #FF0000}}
    .sb{{flex:1;text-align:center;padding:13px 6px;border-right:1px solid #333}}
    .sb:last-child{{border-right:none}}
    .sv{{font-size:24px;font-weight:bold}}
    .sl{{font-size:11px;color:#888;margin-top:3px}}
    #map{{width:100%;height:430px}}
    .legend{{position:absolute;bottom:24px;right:10px;z-index:1000;
             background:rgba(20,20,36,0.93);padding:11px 15px;border-radius:8px;
             color:white;font-size:12px;border:1px solid #444;min-width:155px}}
    .legend h4{{margin:0 0 7px;color:#FF6600;font-size:13px}}
    .dbadge{{position:absolute;top:8px;left:50%;transform:translateX(-50%);
             z-index:1000;background:rgba(0,0,0,0.78);color:#FFD700;
             padding:5px 14px;border-radius:18px;font-size:12px;
             font-weight:bold;border:1px solid #FFD700;white-space:nowrap}}
  </style>
</head>
<body>
  <div id="stats">
    <div class="sb"><div class="sv" style="color:#2196F3">{total_attacks:,}</div><div class="sl">Total Attacks</div></div>
    <div class="sb"><div class="sv" style="color:#FF0000">{n_critical:,}</div><div class="sl">🔴 CRITICAL</div></div>
    <div class="sb"><div class="sv" style="color:#FF6600">{n_high:,}</div><div class="sl">🟠 HIGH</div></div>
    <div class="sb"><div class="sv" style="color:#4CAF50">{n_countries}</div><div class="sl">Countries</div></div>
  </div>
  <div style="position:relative">
    <div id="map"></div>
    <div class="dbadge">📍 Demo Mode — Global Attack Distribution</div>
    <div class="legend"><h4>⚠️ Severity</h4>{legend_html}</div>
  </div>
  <script>
    var map=L.map('map',{{center:[20,10],zoom:2,zoomControl:true,attributionControl:false}});
    L.tileLayer('https://{{s}}.basemaps.cartocdn.com/dark_all/{{z}}/{{x}}/{{y}}{{r}}.png',
      {{maxZoom:18,subdomains:'abcd'}}).addTo(map);
    {markers_js}
  </script>
</body></html>"""

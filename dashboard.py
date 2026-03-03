import dash
from dash import dcc, html, Input, Output
import json, random, asyncio, sys, logging
from datetime import datetime, timedelta
from collections import Counter, defaultdict

sys.path.insert(0, 'C:\\horizonsec')
logging.basicConfig(level=logging.WARNING)

app = dash.Dash(__name__, title="SENTINEL TOUR // GLOBAL CTI")

COUNTRY_COORDS = {
    "US":(37.09,-95.71),"RU":(61.52,105.31),"CN":(35.86,104.19),"UK":(55.37,-3.43),
    "DE":(51.16,10.45),"FR":(46.22,2.21),"JP":(36.20,138.25),"KR":(35.90,127.76),
    "IN":(20.59,78.96),"BR":(-14.23,-51.92),"AU":(-25.27,133.77),"CA":(56.13,-106.34),
    "UA":(48.37,31.16),"IR":(32.42,53.68),"KP":(40.33,127.51),"IL":(31.04,34.85),
    "SG":(1.35,103.81),"AE":(23.42,53.84),"SA":(23.88,45.07),"AR":(-38.41,-63.61),
    "MX":(23.63,-102.55),"CL":(-35.67,-71.54),"CO":(4.57,-74.29),"NG":(9.08,8.67),
    "ZA":(-30.55,22.93),"EG":(26.82,30.80),"TH":(15.87,100.99),"MY":(4.21,108.96),
    "HK":(22.39,114.10),"PK":(30.37,69.34),"TR":(38.96,35.24),"NO":(60.47,8.46),
    "VE":(6.42,-66.58),"CU":(21.52,-77.78),"PE":(-9.18,-75.01),"SY":(34.80,38.99),
    "BY":(53.71,27.97),"IQ":(33.22,43.67),"YE":(15.55,48.52),"LY":(26.33,17.22),
    "Global":(20.0,0.0),"Unknown":(20.0,0.0),
}

SC = {"Tech":"#00ffe5","Finance":"#bf00ff","Government":"#ff3355",
      "Transport":"#ffaa00","Tourism":"#00ff88","Energy":"#ff6600"}

_events = []
_analysis = {}
_last_fetch = None

def fetch_all():
    global _events, _analysis, _last_fetch
    try:
        from collectors.osint_async import OSINTCollector
        from collectors.news_collector import NewsCollector
        from collectors.cyber import CyberThreatCollector
        from processor.risk_scoring import RiskScorer, APTDetector, IOCExtractor, TrendAnalyzer

        async def collect():
            osint  = OSINTCollector()
            news   = NewsCollector()
            cyber  = CyberThreatCollector()
            scorer = RiskScorer()
            apt    = APTDetector()
            ioc    = IOCExtractor()
            trend  = TrendAnalyzer()

            r1, r2, r3 = await asyncio.gather(
                osint.collect_all(),
                news.collect_all_news(),
                cyber.collect_threats(),
                return_exceptions=True,
            )
            all_ev = []
            for r in [r1, r2, r3]:
                if isinstance(r, list): all_ev.extend(r)

            all_ev = await apt.detect_batch(all_ev)
            all_ev = await ioc.extract_batch(all_ev)
            all_ev = await scorer.score_batch(all_ev)
            analysis = trend.analyze(all_ev)
            return all_ev, analysis

        loop = asyncio.new_event_loop()
        events, analysis = loop.run_until_complete(collect())
        loop.close()
        _events = events
        _analysis = analysis
        _last_fetch = datetime.utcnow()
        srcs = len(set(e.get("source","") for e in events))
        print(f"✅ {len(events)} eventos | {srcs} fontes | Risco Global: {analysis.get('global_risk',0)}")
    except Exception as e:
        print(f"Erro: {e}")
        import traceback; traceback.print_exc()

def get_events():
    global _last_fetch
    now = datetime.utcnow()
    if not _last_fetch or (now - _last_fetch).seconds > 1800:
        fetch_all()
    return _events, _analysis

def events_to_locs(events):
    cd = defaultdict(lambda: {"count":0,"max_risk":0,"sector":"Tech","apt":"","titles":[]})
    for e in events:
        c = e.get("country","Global")
        cd[c]["count"] += 1
        cd[c]["max_risk"] = max(cd[c]["max_risk"], e.get("risk_score",5))
        if e.get("apt_group"): cd[c]["apt"] = e["apt_group"]
        if e.get("sector"): cd[c]["sector"] = e["sector"]
        if e.get("description"): cd[c]["titles"].append(e["description"][:50])

    locs = []
    for country, data in cd.items():
        coords = COUNTRY_COORDS.get(country)
        if coords:
            locs.append({
                "lat": coords[0]+random.uniform(-1,1),
                "lon": coords[1]+random.uniform(-1,1),
                "city": country, "country": country,
                "risk": round(data["max_risk"],1),
                "sector": data["sector"], "apt": data["apt"],
                "count": data["count"],
                "sample": data["titles"][:2],
            })
    return locs or get_fallback()

def get_fallback():
    return [
        {"lat":37.77,"lon":-122.41,"city":"US","country":"US","risk":9.2,"sector":"Tech","apt":"APT41","count":5,"sample":[]},
        {"lat":55.75,"lon":37.61,"city":"RU","country":"RU","risk":8.9,"sector":"Government","apt":"APT28","count":4,"sample":[]},
        {"lat":39.90,"lon":116.40,"city":"CN","country":"CN","risk":9.5,"sector":"Tech","apt":"APT10","count":6,"sample":[]},
        {"lat":50.45,"lon":30.52,"city":"UA","country":"UA","risk":9.3,"sector":"Government","apt":"Sandworm","count":4,"sample":[]},
    ]

def get_attacks(locs):
    attacks = []
    high = [l for l in locs if l["risk"] >= 7]
    targets = [l for l in locs if l["risk"] >= 4]
    if len(high) < 2 or len(targets) < 2: return attacks
    for _ in range(14):
        src = random.choice(high)
        dst = random.choice(targets)
        if src != dst:
            attacks.append({
                "src_lat":src["lat"],"src_lon":src["lon"],"src_city":src["city"],
                "dst_lat":dst["lat"],"dst_lon":dst["lon"],"dst_city":dst["city"],
                "type":random.choice(["APT","Malware","Phishing","CVE","Ransomware","Espionage","DDoS","IOC"]),
                "risk":round(min(10,src["risk"]*random.uniform(0.85,1.05)),1),
                "sector":dst["sector"],"apt":src["apt"],
                "time":(datetime.utcnow()-timedelta(seconds=random.randint(0,60))).strftime("%H:%M:%S"),
            })
    return attacks

def make_map(locs, attacks):
    lj = json.dumps(locs)
    aj = json.dumps(attacks)
    sj = json.dumps(SC)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>*{{margin:0;padding:0;box-sizing:border-box;}}html,body,#map{{width:100%;height:100%;background:#020510;}}
.leaflet-container{{background:#020510;}}
@keyframes ripple{{0%{{transform:scale(0.5);opacity:1;}}100%{{transform:scale(4);opacity:0;}}}}
.leaflet-popup-content-wrapper{{background:rgba(2,5,16,0.97);border:1px solid #00ffe5;color:#00ffe5;font-family:monospace;font-size:11px;border-radius:2px;max-width:250px;}}
.leaflet-popup-tip{{background:#00ffe5;}}</style></head>
<body><div id="map"></div>
<script>
var locs={lj};var attacks={aj};var sc={sj};
var map=L.map('map',{{center:[20,10],zoom:2,zoomControl:false,attributionControl:false,minZoom:2,maxZoom:6}});
L.tileLayer('https://{{s}}.basemaps.cartocdn.com/dark_all/{{z}}/{{x}}/{{y}}{{r}}.png',{{subdomains:'abcd'}}).addTo(map);
function gc(s){{return sc[s]||'#00ffe5';}}
function rc(r){{if(r>=9)return'#ff3355';if(r>=7)return'#ffaa00';return'#00ffe5';}}
locs.forEach(function(loc){{
    var c=gc(loc.sector),size=Math.max(5,loc.risk*2.8);
    var sample=loc.sample&&loc.sample.length?'<br><i style="color:rgba(0,255,229,0.6);font-size:10px">'+loc.sample[0]+'...</i>':'';
    var apt=loc.apt?'<br><span style="color:#bf00ff">APT: '+loc.apt+'</span>':'';
    var icon=L.divIcon({{className:'',
        html:'<div style="position:relative;width:'+(size*3)+'px;height:'+(size*3)+'px;">'+
             '<div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);width:'+size+'px;height:'+size+'px;border-radius:50%;background:'+c+';box-shadow:0 0 '+(size*2)+'px '+c+';"></div>'+
             '<div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);width:'+(size*2)+'px;height:'+(size*2)+'px;border-radius:50%;border:1px solid '+c+';opacity:0.4;animation:ripple '+(1.5+Math.random()*1.5)+'s ease-out infinite;"></div>'+
             '</div>',
        iconSize:[size*3,size*3],iconAnchor:[size*1.5,size*1.5]}});
    L.marker([loc.lat,loc.lon],{{icon:icon}})
     .bindPopup('<b>'+loc.city+'</b><br>Eventos: <b>'+loc.count+'</b><br>Risco: <b style="color:'+rc(loc.risk)+'">'+loc.risk+'</b><br>'+loc.sector+apt+sample)
     .addTo(map);
}});
function animLine(src,dst,color){{
    var pts=[],steps=60;
    for(var i=0;i<=steps;i++){{var t=i/steps;pts.push([src[0]+(dst[0]-src[0])*t+Math.sin(Math.PI*t)*14,src[1]+(dst[1]-src[1])*t]);}}
    var drawn=[],idx=0,line=L.polyline([],{{color:color,weight:1.5,opacity:0.9}}).addTo(map);
    var iv=setInterval(function(){{
        if(idx>=pts.length){{clearInterval(iv);
            var f=L.circleMarker(dst,{{radius:16,color:color,fillColor:color,fillOpacity:0.3,weight:2}}).addTo(map);
            setTimeout(function(){{map.removeLayer(f);}},700);setTimeout(function(){{map.removeLayer(line);}},3000);return;}}
        drawn.push(pts[idx]);line.setLatLngs(drawn);idx+=2;
    }},20);
}}
attacks.forEach(function(a,i){{setTimeout(function(){{animLine([a.src_lat,a.src_lon],[a.dst_lat,a.dst_lon],rc(a.risk));}},i*180);}});
</script></body></html>"""

def kpi(label, value, color, sub=""):
    return html.Div([
        html.Div(label, style={"fontFamily":"Orbitron,sans-serif","fontSize":"8px","letterSpacing":"2px","color":"rgba(0,255,229,0.4)","marginBottom":"2px"}),
        html.Div(str(value), style={"fontFamily":"Orbitron,sans-serif","fontSize":"24px","fontWeight":"900","color":color,"lineHeight":"1"}),
        html.Div(sub, style={"fontSize":"8px","color":"rgba(255,255,255,0.25)","marginTop":"2px"}),
    ])

def row(icon, name, value, color):
    return html.Div(style={"display":"flex","justifyContent":"space-between","padding":"3px 4px","borderLeft":f"2px solid {color}","marginBottom":"3px","background":"rgba(0,0,0,0.2)"}, children=[
        html.Span(f"{icon} {name[:20]}", style={"fontSize":"10px","color":"#e0f7ff","overflow":"hidden","textOverflow":"ellipsis","whiteSpace":"nowrap"}),
        html.Span(str(value), style={"fontSize":"11px","fontFamily":"Orbitron,sans-serif","color":color,"fontWeight":"bold","minWidth":"28px","textAlign":"right"}),
    ])

app.layout = html.Div(style={"background":"#020510","height":"100vh","display":"flex","flexDirection":"column","fontFamily":"Share Tech Mono,monospace","overflow":"hidden","margin":"0"}, children=[
    dcc.Interval(id="iv", interval=6000, n_intervals=0),

    # Header
    html.Div(style={"display":"flex","justifyContent":"space-between","alignItems":"center","padding":"7px 16px","borderBottom":"1px solid rgba(0,255,229,0.15)","background":"rgba(2,5,16,0.97)"}, children=[
        html.Div(style={"display":"flex","alignItems":"center","gap":"8px"}, children=[
            html.Span("SENTINEL", style={"fontFamily":"Orbitron,sans-serif","fontSize":"18px","fontWeight":"900","color":"#00ffe5","textShadow":"0 0 20px #00ffe5","letterSpacing":"5px"}),
            html.Span(" TOUR", style={"fontFamily":"Orbitron,sans-serif","fontSize":"18px","fontWeight":"900","color":"#bf00ff","textShadow":"0 0 20px #bf00ff","letterSpacing":"5px"}),
            html.Span("// GLOBAL CYBER THREAT INTELLIGENCE", style={"fontSize":"8px","color":"rgba(0,255,229,0.4)","letterSpacing":"3px"}),
        ]),
        html.Div(style={"display":"flex","gap":"14px","alignItems":"center"}, children=[
            html.Span("● AO VIVO", style={"color":"#00ff88","fontSize":"10px","fontFamily":"Orbitron,sans-serif","letterSpacing":"2px"}),
            html.Span(id="clk", style={"color":"#00ffe5","fontSize":"10px","fontFamily":"Orbitron,sans-serif"}),
            html.Span(id="src_info", style={"fontSize":"9px","color":"rgba(0,255,229,0.5)"}),
            html.Span("THREAT LEVEL: ALTO", style={"fontFamily":"Orbitron,sans-serif","fontSize":"8px","padding":"3px 8px","border":"1px solid rgba(255,0,51,0.4)","color":"#ff4444","background":"rgba(255,0,0,0.08)","letterSpacing":"2px"}),
        ]),
    ]),

    # KPIs
    html.Div(style={"display":"grid","gridTemplateColumns":"repeat(6,1fr)","gap":"5px","padding":"5px 12px"}, children=[
        html.Div(id="kc",  style={"background":"#050d1a","border":"1px solid rgba(255,0,51,0.2)","borderBottom":"2px solid #ff0033","padding":"7px 12px"}),
        html.Div(id="kh",  style={"background":"#050d1a","border":"1px solid rgba(255,102,0,0.2)","borderBottom":"2px solid #ff6600","padding":"7px 12px"}),
        html.Div(id="ka",  style={"background":"#050d1a","border":"1px solid rgba(191,0,255,0.2)","borderBottom":"2px solid #bf00ff","padding":"7px 12px"}),
        html.Div(id="kg",  style={"background":"#050d1a","border":"1px solid rgba(0,255,136,0.2)","borderBottom":"2px solid #00ff88","padding":"7px 12px"}),
        html.Div(id="kt",  style={"background":"#050d1a","border":"1px solid rgba(0,255,229,0.2)","borderBottom":"2px solid #00ffe5","padding":"7px 12px"}),
        html.Div(id="ks",  style={"background":"#050d1a","border":"1px solid rgba(255,170,0,0.2)","borderBottom":"2px solid #ffaa00","padding":"7px 12px"}),
    ]),

    # Mapa + painel
    html.Div(style={"display":"grid","gridTemplateColumns":"1fr 260px","flex":"1","gap":"5px","padding":"0 12px 5px","minHeight":"0"}, children=[
        html.Div(style={"position":"relative","border":"1px solid rgba(0,255,229,0.1)","overflow":"hidden"}, children=[
            html.Div("// MAPA GLOBAL — OTX + CISA + MITRE + NEWS + AVIATION + MARITIME + LATAM", style={"position":"absolute","top":"8px","left":"12px","fontFamily":"Orbitron,sans-serif","fontSize":"7px","letterSpacing":"3px","color":"rgba(0,255,229,0.5)","zIndex":"10"}),
            html.Iframe(id="mf", style={"width":"100%","height":"100%","border":"none"}),
            html.Div(style={"position":"absolute","bottom":"8px","left":"12px","display":"flex","gap":"10px","flexWrap":"wrap","zIndex":"10"}, children=[
                html.Span([html.Span(style={"width":"7px","height":"7px","borderRadius":"50%","background":c,"display":"inline-block","marginRight":"4px"}),html.Span(s,style={"fontSize":"9px","color":"rgba(0,255,229,0.5)"})]) for s,c in SC.items()
            ]),
        ]),
        html.Div(style={"display":"flex","flexDirection":"column","gap":"5px"}, children=[
            html.Div(style={"background":"#050d1a","border":"1px solid rgba(0,255,229,0.08)","flex":"1","overflow":"hidden","padding":"7px 8px 4px"}, children=[
                html.Div("// TOP PAISES", style={"fontFamily":"Orbitron,sans-serif","fontSize":"7px","letterSpacing":"3px","color":"rgba(0,255,229,0.5)","marginBottom":"4px"}),
                html.Div(id="tgt"),
            ]),
            html.Div(style={"background":"#050d1a","border":"1px solid rgba(0,255,229,0.08)","flex":"1","overflow":"hidden","padding":"7px 8px 4px"}, children=[
                html.Div("// FONTES ATIVAS", style={"fontFamily":"Orbitron,sans-serif","fontSize":"7px","letterSpacing":"3px","color":"rgba(0,255,229,0.5)","marginBottom":"4px"}),
                html.Div(id="org"),
            ]),
            html.Div(style={"background":"#050d1a","border":"1px solid rgba(0,255,229,0.08)","flex":"1","overflow":"hidden","padding":"7px 8px 4px"}, children=[
                html.Div("// APT + SETORES", style={"fontFamily":"Orbitron,sans-serif","fontSize":"7px","letterSpacing":"3px","color":"rgba(0,255,229,0.5)","marginBottom":"4px"}),
                html.Div(id="apt"),
            ]),
        ]),
    ]),

    # Console SIEM
    html.Div(style={"background":"rgba(2,5,16,0.98)","borderTop":"1px solid rgba(0,255,229,0.1)","padding":"5px 12px"}, children=[
        html.Div("// CONSOLE SIEM — INTELIGENCIA GLOBAL | OTX + CISA + MITRE + 40 FONTES RSS + AVIACAO + MARITIMO + LATAM", style={"fontFamily":"Orbitron,sans-serif","fontSize":"7px","letterSpacing":"3px","color":"rgba(0,255,229,0.5)","marginBottom":"3px"}),
        html.Div(id="log", style={"display":"flex","flexDirection":"column","gap":"1px","maxHeight":"90px","overflow":"hidden"}),
    ]),
])

@app.callback(
    Output("clk","children"), Output("src_info","children"),
    Output("kc","children"), Output("kh","children"), Output("ka","children"),
    Output("kg","children"), Output("kt","children"), Output("ks","children"),
    Output("mf","srcDoc"),
    Output("tgt","children"), Output("org","children"),
    Output("apt","children"), Output("log","children"),
    Input("iv","n_intervals"),
)
def update(n):
    events, analysis = get_events()
    locs    = events_to_locs(events)
    attacks = get_attacks(locs)

    crit  = analysis.get("critical_count", sum(1 for e in events if e.get("risk_score",0)>=9))
    high  = analysis.get("high_count",    sum(1 for e in events if e.get("risk_score",0)>=7))
    apt_n = sum(1 for e in events if e.get("apt_group",""))
    grisk = analysis.get("global_risk",   round(sum(e.get("risk_score",5) for e in events)/max(len(events),1),1))
    total = len(events)
    srcs  = len(set(e.get("source","") for e in events))
    clk   = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    src_info = f"{srcs} fontes | {total} eventos"

    dc, sc2, ac, secc = {},{},{},{}
    for e in events:
        c = e.get("country","Global"); dc[c]   = dc.get(c,0)+1
        s = e.get("source","?");      sc2[s]   = sc2.get(s,0)+1
        a = e.get("apt_group","");
        if a: ac[a] = ac.get(a,0)+1
        sec = e.get("sector","Tech"); secc[sec] = secc.get(sec,0)+1

    tgt = [row("🎯",k,v,"#ff3355") for k,v in sorted(dc.items(),key=lambda x:x[1],reverse=True)[:8]]
    org = [row("📡",k,v,"#00ffe5") for k,v in sorted(sc2.items(),key=lambda x:x[1],reverse=True)[:8]]
    apt_rows = [row("🔴",k,v,"#bf00ff") for k,v in sorted(ac.items(),key=lambda x:x[1],reverse=True)[:4]]
    sec_rows = [row("📊",k,v,SC.get(k,"#00ffe5")) for k,v in sorted(secc.items(),key=lambda x:x[1],reverse=True)[:4]]

    log = []
    for e in sorted(events, key=lambda x: x.get("risk_score",0), reverse=True)[:10]:
        r = e.get("risk_score",0)
        c = "#ff3355" if r>=9 else "#ffaa00" if r>=7 else "#00ffe5" if r>=5 else "rgba(0,255,229,0.4)"
        prefix = "[CRITICAL]" if r>=9 else "[HIGH]   " if r>=7 else "[INFO]   "
        apt_tag = f" [{e.get('apt_group','')}]" if e.get("apt_group") else ""
        kc_tag  = f" KC:{','.join(e.get('kill_chain',[])[:2])}" if e.get("kill_chain") else ""
        cve_tag = f" {e.get('iocs',{}).get('cves',[''])[0]}" if e.get("iocs",{}).get("cves") else ""
        log.append(html.Div(style={"display":"flex","gap":"6px","fontSize":"9px","padding":"1px 0","borderBottom":"1px solid rgba(0,255,229,0.04)"}, children=[
            html.Span(prefix, style={"color":c,"minWidth":"68px","fontWeight":"bold"}),
            html.Span(e.get("source","")[:14], style={"color":"rgba(0,255,229,0.6)","minWidth":"105px"}),
            html.Span(e.get("description","")[:65]+apt_tag+kc_tag+cve_tag, style={"color":"#e0f7ff","flex":"1","overflow":"hidden","textOverflow":"ellipsis","whiteSpace":"nowrap"}),
            html.Span(str(r), style={"color":c,"fontFamily":"Orbitron,sans-serif","fontSize":"9px","minWidth":"28px","textAlign":"right"}),
        ]))

    return (
        clk, src_info,
        kpi("CRITICOS",    crit,  "#ff3355", "score≥9"),
        kpi("ALTO RISCO",  high,  "#ff8800", "score≥7"),
        kpi("APT ATIVOS",  apt_n, "#cc44ff", "detectados"),
        kpi("RISCO GLOBAL",grisk, "#00ff88", "admiralty"),
        kpi("TOTAL",       total, "#00ffe5", "eventos"),
        kpi("FONTES",      srcs,  "#ffaa00", "ativas"),
        make_map(locs, attacks),
        tgt, org, apt_rows+sec_rows, log,
    )

if __name__ == "__main__":
    print("🚀 Iniciando Sentinel Tour - Global CTI Platform")
    print("Carregando: OTX + CISA + MITRE + News + Aviation + Maritime + LATAM + IA...")
    fetch_all()
    print(f"✅ Sistema pronto! Acesse: http://localhost:8050")
    app.run(debug=False, host="0.0.0.0", port=8050)

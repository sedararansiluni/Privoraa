import json, pathlib
p = pathlib.Path(__file__).parent.parent / "rules.json"
rules = json.loads(p.read_text())
# securepubads.g.doubleclick.net is already covered by the doubleclick.net rule
rules = [r for r in rules if r["id"] < 87 and r["condition"].get("requestDomains") != ["securepubads.g.doubleclick.net"]]
# Networks whose main business includes pop-up / pop-under delivery.
extra = ["popcash.net","propu.sh","monetag.com","adcash.com","hilltopads.com","exosrv.com","realsrv.com",
         "magsrv.com","popmyads.com","highperformanceformat.com","effectivecpmnetwork.com",
         "onclickalgo.com","onclickperformance.com","adskeeper.com","a-ads.com"]
for i, d in enumerate(extra):
    rules.append({"id": 100+i, "priority": 1, "action": {"type": "block"},
                  "condition": {"requestDomains": [d], "domainType": "thirdParty"}})
popunder = extra[:13] + ["popads.net","propellerads.com","clickadu.com","hilltopads.net","adsterra.com",
                         "exoclick.com","juicyads.com","trafficstars.com","trafficjunky.net"]
# Rules without resourceTypes never match main_frame, so tab/redirect navigations need their own rule.
rules.append({"id": 200, "priority": 1, "action": {"type": "block"},
              "condition": {"requestDomains": popunder, "resourceTypes": ["main_frame"]}})
rules.append({"id": 201, "priority": 1, "action": {"type": "block"},
              "condition": {"urlFilter": "||google.com/pagead/", "domainType": "thirdParty",
                            "resourceTypes": ["script","image","sub_frame","xmlhttprequest"]}})
p.write_text(json.dumps(rules, indent=1) + "\n")

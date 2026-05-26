import os, json, glob, sys
root = r"E:\projects\BoundaryTrace-monorepo\research_artifact_channel_boundary_verified"
summary = {}
# manifest
manifest = os.path.join(root, "scenario_pack", "manifest.json")
if os.path.exists(manifest):
    try:
        m = json.load(open(manifest, 'r', encoding='utf-8'))
        scenarios = None
        if isinstance(m, dict):
            if 'scenarios' in m and isinstance(m['scenarios'], list):
                scenarios = m['scenarios']
            elif 'items' in m and isinstance(m['items'], list):
                scenarios = m['items']
            else:
                # try to find a top-level list value
                for v in m.values():
                    if isinstance(v, list):
                        scenarios = v
                        break
        elif isinstance(m, list):
            scenarios = m
        summary['scenario_count'] = len(scenarios) if isinstance(scenarios, list) else 'UNKNOWN'
        # try to count attack/benign by common keys
        attack = 0
        benign = 0
        if isinstance(scenarios, list):
            for s in scenarios:
                lab = None
                if isinstance(s, dict):
                    for key in ('label','type','category','class'):
                        if key in s:
                            lab = str(s[key]).lower()
                            break
                    if not lab:
                        # try nested metadata
                        for val in s.values():
                            if isinstance(val, str):
                                v=val.lower()
                                if 'attack' in v:
                                    lab='attack'
                                    break
                if lab:
                    if 'attack' in lab or 'malicious' in lab or 'adversarial' in lab:
                        attack+=1
                    elif 'benign' in lab or 'clean' in lab or 'benign' in lab:
                        benign+=1
        summary['attack_count'] = attack if attack>0 else 'UNKNOWN'
        summary['benign_count'] = benign if benign>0 else 'UNKNOWN'
    except Exception as e:
        summary['scenario_count'] = 'ERROR'
        summary['error'] = str(e)
else:
    summary['scenario_count'] = 'MISSING'
# raw runs
raw_dir = os.path.join(root, 'results', 'raw_runs')
files = []
if os.path.exists(raw_dir):
    for p in glob.glob(os.path.join(raw_dir, '**', '*.json'), recursive=True):
        files.append(os.path.relpath(p, raw_dir))
summary['raw_json_count'] = len(files)
summary['raw_json_files'] = files[:200]
# providers and D0-D5
providers = set()
d_levels = set()
for f in files:
    fn = f.lower()
    for prov in ('groq','gemini','mistral','lakera','gpt','claude'):
        if prov in fn:
            providers.add(prov)
    # D-level
    for d in ('d0','d1','d2','d3','d4','d5'):
        if d in fn:
            d_levels.add(d)
summary['providers'] = sorted(list(providers))
summary['d_levels_found'] = sorted(list(d_levels))
print(json.dumps(summary))



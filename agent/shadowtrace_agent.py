#!/usr/bin/env python3
"""ShadowTrace endpoint agent.

Read-only inventory of AI tooling and risky settings on this machine
(macOS, Linux, Windows). Standard library only. Never records secret values,
only where a secret was found and what kind it is.

Usage:
  python3 shadowtrace_agent.py                 write shadowtrace_scan.json (import it in the dashboard)
  python3 shadowtrace_agent.py --stdout        print the scan as JSON
  python3 shadowtrace_agent.py --upload URL    send the scan to a ShadowTrace backend, e.g.
                                               --upload https://shadowtrace.<you>.workers.dev
      The upload key is read from the SHADOWTRACE_KEY environment variable, not from the
      command line, so it does not end up in shell history or the process list.
      By default the hostname is replaced by a short hash and no username is sent.
      Add --real-hostname to send the real hostname.
"""
import hashlib,json,os,platform,re,socket,subprocess,sys,urllib.error,urllib.request
from datetime import datetime,timezone
from pathlib import Path

home=Path.home()

# canonical app key -> regex over the process command line
procSignatures={
    'ollama':r'(^|[/\\ ])ollama(\.exe)?( |$)',
    'lm-studio':r'LM Studio|lm-studio|(^|[/\\ ])lms( |$)',
    'cursor':r'Cursor\.app|(^|[/\\])cursor(\.exe)?( |$)',
    'claude-code':r'(^|[/\\ ])claude( |$)|claude-code',
    'windsurf':r'Windsurf',
    'gpt4all':r'gpt4all',
    'open-webui':r'open-webui',
    'copilot':r'copilot-language-server|copilot-agent',
}
# local inference servers: port -> service
modelPorts={11434:'ollama',1234:'lm-studio',8188:'comfyui',7860:'gradio',3000:'open-webui'}
mcpConfigs=[
    home/'.cursor'/'mcp.json',
    home/'.claude.json',
    home/'.codeium'/'windsurf'/'mcp_config.json',
    home/'Library'/'Application Support'/'Claude'/'claude_desktop_config.json',
    home/'.config'/'Claude'/'claude_desktop_config.json',
    Path(os.environ.get('APPDATA',''))/'Claude'/'claude_desktop_config.json' if os.environ.get('APPDATA') else None,
]
rcFiles=['.zshrc','.zshenv','.bashrc','.bash_profile','.profile','.env']
keyVarRe=re.compile(r'^\s*(?:export\s+)?((?:OPENAI|ANTHROPIC|GEMINI|GOOGLE|HF|HUGGINGFACE|COHERE|MISTRAL|GROQ|OPENROUTER)_[A-Z_]*(?:KEY|TOKEN))\s*=\s*[\'"]?([^\s\'"$]{12,})',re.M)
modelExts={'.gguf','.safetensors','.pt','.pkl','.ckpt'}

def tilde(p):
    """Replace the home directory with ~ so the scan file does not leak the username in paths."""
    s=str(p)
    return '~'+s[len(str(home)):] if s.startswith(str(home)) else s

def listProcesses():
    try:
        if os.name=='nt':
            out=subprocess.run(['tasklist','/fo','csv','/nh'],capture_output=True,text=True,timeout=20).stdout
            return [line.split('","')[0].strip('"') for line in out.splitlines() if line]
        return subprocess.run(['ps','-eo','args='],capture_output=True,text=True,timeout=20).stdout.splitlines()
    except Exception:
        return []

def scanProcesses():
    events,seen=[],set()
    for line in listProcesses():
        for key,pattern in procSignatures.items():
            if key not in seen and re.search(pattern,line,re.I):
                seen.add(key)
                events.append({'type':'process','proc':key,'parent':'','cmd':''})
    return events

def lanAddress():
    """Local LAN IP via a UDP socket. connect() on UDP sends no packets."""
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255',1))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()

def portOpen(addr,port):
    try:
        with socket.create_connection((addr,port),timeout=0.4):
            return True
    except Exception:
        return False

def scanListeners():
    """A server reachable on the LAN address is bound beyond loopback."""
    events,lan=[],lanAddress()
    for port,service in modelPorts.items():
        if not portOpen('127.0.0.1',port):
            continue
        exposed=bool(lan) and not lan.startswith('127.') and portOpen(lan,port)
        events.append({'type':'listener','service':service,'port':port,'bind':'0.0.0.0' if exposed else '127.0.0.1'})
    return events

def classifyMcp(name,command,args):
    joined=' '.join([name,command]+args)
    caps=[]
    if re.search(r'shell|bash|exec|terminal|command',joined,re.I):
        caps.append('shell')
    broadRoots={'/','~',str(home),'C:\\','C:/'}
    if re.search(r'filesystem',joined,re.I) and any(a in broadRoots for a in args):
        caps.append('fs-broad')
    pinned=True
    if Path(command).name in ('npx','bunx','uvx','pipx'):
        pkg=next((a for a in args if not a.startswith('-')),'')
        pinned=bool(re.search(r'.@\d|==\d',pkg))
    return caps,pinned

def scanMcp():
    events=[]
    for path in mcpConfigs:
        if not path or not path.is_file():
            continue
        try:
            data=json.loads(path.read_text(encoding='utf-8',errors='ignore'))
        except Exception:
            continue
        servers=data.get('mcpServers') if isinstance(data,dict) else None
        if not isinstance(servers,dict):
            continue
        for name,cfg in servers.items():
            if not isinstance(cfg,dict):
                continue
            command=str(cfg.get('command') or cfg.get('url') or '')
            args=[str(a) for a in cfg.get('args') or []]
            caps,pinned=classifyMcp(str(name),command,args)
            events.append({'type':'mcp','server':str(name),'command':' '.join([command]+args)[:300],'caps':caps,'pinned':pinned})
            env=cfg.get('env') if isinstance(cfg.get('env'),dict) else {}
            for k,v in env.items():
                if re.search(r'KEY|TOKEN|SECRET|PASSWORD',str(k),re.I) and isinstance(v,str) and len(v)>=12 and not v.startswith('${'):
                    events.append({'type':'secret','path':tilde(path),'kind':str(k)})
    return events

def scanSecrets():
    events=[]
    for name in rcFiles:
        path=home/name
        if not path.is_file():
            continue
        try:
            text=path.read_text(encoding='utf-8',errors='ignore')
        except Exception:
            continue
        for m in keyVarRe.finditer(text):
            events.append({'type':'secret','path':tilde(path),'kind':m.group(1)})  # variable name only
    return events

def scanModelFiles():
    events=[]
    for folder in (home/'Downloads',home/'models'):
        if not folder.is_dir():
            continue
        try:
            for f in folder.iterdir():
                if f.is_file() and f.suffix.lower() in modelExts and f.stat().st_size>10*1024*1024:
                    events.append({'type':'file','path':tilde(f),'ext':f.suffix.lower(),'srcDomain':''})
        except Exception:
            continue
    return events

# process-name fragments of common EDR / endpoint-protection sensors
sensorSignatures=r'falcond|falcon-sensor|com\.crowdstrike|CSFalconService|MsMpEng|MsSense|wdavdaemon|mdatp|SentinelAgent|sentinelone|sentineld|cbdaemon|CbDefense|elastic-endpoin|osqueryd'

def runQuiet(cmd):
    try:
        return subprocess.run(cmd,capture_output=True,text=True,timeout=10).stdout
    except Exception:
        return ''

def scanSensor():
    """Is any known endpoint security sensor running?"""
    if os.name=='nt':
        names=listProcesses()
    else:
        names=runQuiet(['ps','-eo','comm=']).splitlines()  # executable names only, not arguments
    running=any(re.search(sensorSignatures,name,re.I) for name in names)
    return [{'type':'sensor','state':'running' if running else 'absent'}]

def scanPosture():
    """Ask the OS whether the firewall and disk encryption are on. Only reports what it can read without admin rights."""
    events,system=[],platform.system()
    def add(check,out,onPattern,offPattern):
        if re.search(onPattern,out,re.I):
            events.append({'type':'posture','check':check,'state':'on'})
        elif re.search(offPattern,out,re.I):
            events.append({'type':'posture','check':check,'state':'off'})
    if system=='Darwin':
        add('firewall',runQuiet(['/usr/libexec/ApplicationFirewall/socketfilterfw','--getglobalstate']),r'enabled|State = [12]',r'disabled|State = 0')
        add('diskEncryption',runQuiet(['fdesetup','status']),r'FileVault is On',r'FileVault is Off')
    elif system=='Windows':
        out=runQuiet(['netsh','advfirewall','show','allprofiles','state'])
        states=re.findall(r'^State\s+(ON|OFF)',out,re.I|re.M)
        if states:
            events.append({'type':'posture','check':'firewall','state':'off' if any(s.upper()=='OFF' for s in states) else 'on'})
    return events

def anonymousHost():
    """Stable pseudonym for this machine, so the backend never learns the real hostname."""
    return 'host-'+hashlib.sha256(socket.gethostname().encode()).hexdigest()[:8]

def upload(scan,baseUrl):
    key=os.environ.get('SHADOWTRACE_KEY','')
    if not key:
        sys.exit('Set the SHADOWTRACE_KEY environment variable to the ingest key first.')
    isLocal=re.match(r'^http://(localhost|127\.0\.0\.1)(:\d+)?(/|$)',baseUrl)
    if not baseUrl.startswith('https://') and not isLocal:
        sys.exit('Refusing to send the key over plain HTTP. Use an https:// URL.')
    body=json.dumps(scan).encode()
    req=urllib.request.Request(baseUrl.rstrip('/')+'/api/scans',data=body,method='POST',
        headers={'content-type':'application/json','authorization':'Bearer '+key,'user-agent':'shadowtrace-agent/1'})
    try:
        with urllib.request.urlopen(req,timeout=20) as res:
            print('Uploaded as',scan['host'],'->',res.read().decode())
    except urllib.error.HTTPError as err:
        sys.exit(f'Upload rejected: HTTP {err.code} {err.read().decode()[:200]}')
    except Exception as err:
        sys.exit(f'Upload failed: {err}')

def main():
    events=scanProcesses()+scanListeners()+scanMcp()+scanSecrets()+scanSensor()+scanPosture()+scanModelFiles()
    scan={'schema':'shadowtrace/v1','host':socket.gethostname(),'os':platform.system().replace('Darwin','macOS'),
          'collectedAt':datetime.now(timezone.utc).isoformat(),'events':events}
    if '--upload' in sys.argv:
        idx=sys.argv.index('--upload')
        if idx+1>=len(sys.argv):
            sys.exit('Usage: --upload https://your-worker.workers.dev')
        if '--real-hostname' not in sys.argv:
            scan['host']=anonymousHost()
        scan['host']=re.sub(r'[^A-Za-z0-9._-]','-',scan['host'])[:64]
        upload(scan,sys.argv[idx+1])
        return
    if '--stdout' in sys.argv:
        print(json.dumps(scan,indent=1))
        return
    Path('shadowtrace_scan.json').write_text(json.dumps(scan,indent=1))
    counts={}
    for e in events:
        counts[e['type']]=counts.get(e['type'],0)+1
    print('Wrote shadowtrace_scan.json:',', '.join(f'{v} {k}' for k,v in counts.items()) or 'nothing AI-related found')

if __name__=='__main__':
    main()

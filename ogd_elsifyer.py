#!/usr/bin/env python3
"""OGD Elsifyer SafeEngine 0.2.1 ALPHA (2026-12-23) - Fallout 4 AE.

Read-only audit by default. A conversion writes a new ESP outside Data, never
edits a live plugin, never compacts FormIDs or renames plugins.
The only commands that write inside Data are `restore` and `r88-unflag --install`,
both require --confirm, take a backup first and replace the file atomically.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, os, re, struct, subprocess, sys, textwrap, time
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path

def _detect_lang() -> str:
    a=sys.argv
    if '--lang' in a and a.index('--lang')+1<len(a): return 'en' if a[a.index('--lang')+1].lower().startswith('en') else 'it'
    return 'en' if os.environ.get('OGD_LANG','').lower().startswith('en') else 'it'
LANG=_detect_lang()
def _(it:str,en:str) -> str:
    """Testo nella lingua scelta (--lang it|en, o variabile OGD_LANG)."""
    return en if LANG=='en' else it

VERSION = '0.2.1 ALPHA'
BUILD = '20261223'
TOOL_DIR = Path(__file__).resolve().parent

def find_data(tool_dir:Path=TOOL_DIR) -> Path:
    """Data folder: next to the tool (tool folder inside the game folder), else the path in the Windows registry."""
    near=tool_dir.parent/'Data'
    if (near/'Fallout4.esm').is_file():return near
    if os.name=='nt':
        import winreg
        for sub in (r'SOFTWARE\WOW6432Node\Bethesda Softworks\Fallout4',r'SOFTWARE\Bethesda Softworks\Fallout4'):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,sub) as k:p=Path(winreg.QueryValueEx(k,'installed path')[0])/'Data'
            except OSError:continue
            if (p/'Fallout4.esm').is_file():return p
    return near
DEFAULT_DATA = find_data()
DEFAULT_REGISTRY = TOOL_DIR / 'OGD_Elsifyer_Registry.json'
DEFAULT_BACKUPS = TOOL_DIR / 'OGD_Elsifyer_Backups'
R88_LOG = Path('ESLify') / 'ESLify_LOG.txt'
ESL, ESM, LOCALIZED = 0x200, 0x1, 0x80
EXTENSIONS = {'.esp', '.esm', '.esl'}
# Only ordinary override records are eligible in this release. Even these
# require a real-world xEdit/AE review; no static scan can prove runtime safety.
ALLOWED = {'GMST','GLOB','LVLI','LVLN','LVSP','FLST','COBJ','MISC','AMMO','INGR','ALCH','BOOK','AVIF'}
SENSITIVE = {'RACE','HDPT','NPC_','ARMA','ARMO','CELL','WRLD','REFR','ACHR','QUST','DIAL','INFO','NAVM','NAVI','PACK','SCEN','PERK','MGEF','SPEL','OMOD','WEAP','TXST','MATT'}
# Record types that, flagged ESL by R88, are the typical cause of dark faces / broken presets.
R88_FACE_RISK = {'RACE','HDPT','NPC_','TXST','ARMA'}
BLOCKING_PROCESSES = {'fallout4.exe','fo4edit.exe','fo4edit64.exe','xedit.exe','xedit64.exe','creationkit.exe'}
HEADER = struct.Struct('<4sIIIII')
LIGHT_LIMIT = 4096
NORMAL_LIMIT = 254  # slot 00-FD: FE e' riservato ai plugin light, FF ai salvataggi
# Caricati dal gioco anche se non compaiono in plugins.txt (piu' quelli elencati in Fallout4.ccc).
IMPLICIT = {'fallout4.esm','dlcrobot.esm','dlcworkshop01.esm','dlccoast.esm','dlcworkshop02.esm','dlcworkshop03.esm','dlcnukaworld.esm','dlcultrahighresolution.esm'}
MAX_HEADER = 16 * 1024 * 1024

class FormatError(ValueError): pass

@dataclass
class HeaderInfo:
    flags: int
    masters: list[str]
    version: float | None = None

@dataclass
class Audit:
    name: str
    status: str = 'BLOCK'
    flags: str = ''
    master_count: int = 0
    own_records: int = 0
    own_out_of_range: int = 0
    own_below_800: int = 0
    highest_own_id: str = '0x000000'
    records: dict[str, int] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    dependents: list[str] = field(default_factory=list)
    preset_refs: list[str] = field(default_factory=list)
    r88: str = ''
    ogd_registry: str = ''

def now() -> str: return datetime.now().isoformat(timespec='seconds')

def sha256(p: Path) -> str:
    h=hashlib.sha256()
    with p.open('rb') as stream:
        while chunk:=stream.read(1024*1024): h.update(chunk)
    return h.hexdigest()

def subrecords(blob: bytes):
    i=0; extended=None
    while i<len(blob):
        if i+6>len(blob): raise FormatError('truncated TES4 subrecord header')
        key,n=struct.unpack_from('<4sH',blob,i); i+=6
        if key==b'XXXX':
            if extended is not None or n!=4 or i+4>len(blob): raise FormatError('invalid XXXX')
            extended=struct.unpack_from('<I',blob,i)[0]; i+=4;continue
        if extended is not None:n,extended=extended,None
        if i+n>len(blob):raise FormatError('truncated TES4 subrecord')
        yield key,blob[i:i+n];i+=n
    if extended is not None:raise FormatError('dangling XXXX')

def get_header(p:Path) -> HeaderInfo:
    with p.open('rb') as f:
        raw=f.read(24)
        if len(raw)!=24:raise FormatError('short header')
        tag,size,flags,fid,_v1,_v2=HEADER.unpack(raw)
        if tag!=b'TES4' or fid!=0 or size>MAX_HEADER or flags&0x40000:raise FormatError('invalid TES4 header')
        blob=f.read(size)
        if len(blob)!=size:raise FormatError('short TES4 data')
    masters=[]; ver=None
    for key,val in subrecords(blob):
        if key==b'MAST':
            name=val.rstrip(b'\0').decode('utf-8',errors='strict')
            if not name or Path(name).name!=name or Path(name).suffix.lower() not in EXTENSIONS:raise FormatError('invalid master name')
            masters.append(name)
        elif key==b'HEDR':
            if len(val)<12:raise FormatError('short HEDR')
            ver=struct.unpack_from('<f',val)[0]
    if ver is None or len(masters)>253 or len(set(m.lower() for m in masters))!=len(masters):raise FormatError('invalid header metadata')
    return HeaderInfo(flags,masters,ver)

def scan_records(p:Path,master_count:int):
    """Inspect record headers; GRUP size includes its 24-byte header."""
    counts=Counter(); own=[]; invalid=[]; record_ids=set()
    length=p.stat().st_size
    with p.open('rb') as f:
        initial=f.read(24); _t,size,_f,_i,_v1,_v2=HEADER.unpack(initial); start=24+size
        def walk(pos,end,depth=0):
            if depth>64:raise FormatError('group nesting too deep')
            while pos<end:
                if end-pos<24:raise FormatError('truncated record/group')
                f.seek(pos); raw=f.read(24)
                if len(raw)!=24:raise FormatError('short record')
                tag,size,flags,fid,_v1,_v2=HEADER.unpack(raw)
                if tag==b'GRUP':
                    if size<24 or pos+size>end:raise FormatError('invalid group bounds')
                    walk(pos+24,pos+size,depth+1);pos+=size;continue
                if not re.fullmatch(rb'[A-Z0-9_]{4}',tag) or pos+24+size>end:raise FormatError('invalid record bounds/tag')
                if tag==b'TES4':raise FormatError('nested TES4')
                typ=tag.decode('ascii'); counts[typ]+=1
                index=fid>>24; obj=fid&0xffffff
                if fid==0 or index>master_count:invalid.append(fid)
                elif index==master_count:own.append(obj)
                if fid in record_ids:invalid.append(fid)
                record_ids.add(fid);pos+=24+size
        walk(start,length)
    return counts,own,invalid

def outside(path:Path, data:Path) -> bool:
    path=path.resolve()
    return not (path==data or data in path.parents)

def atomic_write_json(path:Path, obj) -> None:
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+'.tmp')
    with tmp.open('w',encoding='utf-8') as f:
        json.dump(obj,f,indent=2,ensure_ascii=False);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)

# --------------------------------------------------------------------------- registry

class Registry:
    """Persistent log of every plugin OGD has touched (copies, backups, restores)."""
    def __init__(self,path:Path):
        self.path=path.resolve()
        self.entries:list[dict]=[]
        if self.path.exists():
            try:data=json.loads(self.path.read_text(encoding='utf-8'))
            except ValueError as e:raise RuntimeError(_(f'Registro OGD danneggiato ({e}): {self.path}. Rinominalo (es. .bak) per ripartire con un registro nuovo; i backup restano validi.',f'OGD registry damaged ({e}): {self.path}. Rename it (e.g. .bak) to start a new registry; backups stay valid.')) from None
            if not isinstance(data,dict) or not isinstance(data.get('entries'),list):raise RuntimeError(f'registry not valid: {self.path}')
            self.entries=data['entries']
    def add(self,**entry) -> dict:
        entry={'time':now(),'tool':f'{VERSION} {BUILD}',**entry}
        self.entries.append(entry)
        atomic_write_json(self.path,{'format':1,'entries':self.entries})
        return entry
    def for_plugin(self,name:str) -> list[dict]:
        return [e for e in self.entries if e.get('plugin','').lower()==name.lower()]
    def known_hashes(self,name:str) -> dict[str,str]:
        """sha256 -> description of what that content is."""
        out={}
        for e in self.for_plugin(name):
            if e.get('sha256_before'):out.setdefault(e['sha256_before'],f"original before {e['action']} ({e['time'][:10]})")
            if e.get('sha256_after'):out[e['sha256_after']]=f"result of {e['action']} ({e['time'][:10]})"
        return out

# --------------------------------------------------------------------------- context / audit

class Context:
    def __init__(self,data:Path,registry:Registry|None=None):
        if not data.is_dir():raise RuntimeError(_(f'Cartella Data di Fallout 4 non trovata: {data}. Metti la cartella del programma dentro quella del gioco, oppure indica il percorso con --data.',f'Fallout 4 Data folder not found: {data}. Put the tool folder inside the game folder, or give the path with --data.'))
        self.data=data.resolve(strict=True)
        self.registry=registry
        self.files={p.name.lower():p for p in self.data.iterdir() if p.is_file() and p.suffix.lower() in EXTENSIONS}
        self.headers={};self.errors={};self.dependents=defaultdict(list);self.refs=defaultdict(set)
        for key,p in self.files.items():
            try:
                h=get_header(p);self.headers[key]=h
                for m in h.masters:self.dependents[m.lower()].append(p.name)
            except (OSError,ValueError,UnicodeError,struct.error) as e:self.errors[key]=str(e)
        f4ee=self.data/'F4SE/Plugins/F4EE'
        if f4ee.is_dir():
            for p in f4ee.rglob('*.json'):
                try:
                    if p.stat().st_size>8*1024*1024:continue
                    text=p.read_text(encoding='utf-8-sig',errors='strict')
                    low=text.lower()
                    # Literal plugin name followed by a delimiter: not a substring match.
                    for key in self.files:
                        if key+'|' in low or '"'+key+'"' in low:self.refs[key].add(str(p.relative_to(self.data)))
                except (OSError,UnicodeError):continue
        self.names={p.name.lower() for p in self.data.iterdir()}
        # R88 ESLify (Ruddy88, FO4Edit script) writes the plugins it flagged here.
        # The .pas overwrites the file at every run: only the LAST run is known.
        self.r88_log=self.data/R88_LOG
        self.r88=set(); self.r88_info={'log':str(self.r88_log),'present':False}
        if self.r88_log.is_file():
            raw=self.r88_log.read_bytes()
            try:text=raw.decode('utf-8-sig')
            except UnicodeDecodeError:text=raw.decode('cp1252',errors='replace')  # FO4Edit TStringList saves ANSI
            lines=[x.strip() for x in text.splitlines()]
            self.r88={x.lower() for x in lines if x}
            self.r88_info={'log':str(self.r88_log),'present':True,'entries':len(self.r88),
                           'modified':datetime.fromtimestamp(self.r88_log.stat().st_mtime).isoformat(timespec='seconds'),
                           'note':_('R88 sovrascrive questo log a ogni avvio: resta solo il suo ultimo giro','R88 overwrites this log at every run: only its last run is recorded')}

    def audit(self,key:str)->Audit:
        p=self.files[key]; a=Audit(p.name)
        if key in self.errors:a.reasons.append(self.errors[key]);return a
        h=self.headers[key];a.flags=f'0x{h.flags:08X}';a.master_count=len(h.masters)
        a.dependents=sorted(self.dependents[key]);a.preset_refs=sorted(self.refs[key])
        if p.suffix.lower()=='.esl' or h.flags&ESL:
            a.status='ALREADY_LIGHT'
            # Validate already-light files too; never rewrite them.
        elif p.suffix.lower()!='.esp' or h.flags&ESM:a.reasons.append(_('ESM/master: mai convertire','ESM/master: never convert'))
        if h.flags&LOCALIZED:a.reasons.append(_('plugin localizzato: testi in file esterni','localized plugin: external strings'))
        if not h.masters:a.reasons.append(_('nessun master: non è una patch di modifica','no masters; not an override patch'))
        missing=[x for x in h.masters if x.lower() not in self.files]
        if missing:a.reasons.append(_('master mancanti: ','missing masters: ')+', '.join(missing))
        if a.dependents:a.reasons.append(_('altri plugin installati dipendono da questo file','other installed plugins depend on this file'))
        if a.preset_refs:a.reasons.append(_('preset o configurazioni LooksMenu che lo nominano','LooksMenu external preset/config references'))
        stem=p.stem.lower()
        if any(n==stem+'.ba2' or (n.startswith(stem+' - ') and n.endswith('.ba2')) for n in self.names):a.reasons.append(_('archivi BA2 con lo stesso nome del plugin','plugin-associated BA2 assets'))
        if stem+'.ini' in self.names:a.reasons.append(_('file INI con lo stesso nome del plugin','plugin-associated INI'))
        facegen=self.facegen(p.name)
        if facegen:a.reasons.append(_('dati FaceGen (volti) legati al plugin: ','plugin-associated FaceGen data: ')+', '.join(facegen))
        race_name=bool(re.search(r'animated.?race|custom.?race|racecustomizer|looksmenu|facegen|headpart|frankrace|old.?gamer',stem,re.I))
        if race_name:a.reasons.append(_('nome file da razza/personaggio personalizzato','custom race/character-related filename'))
        types=Counter()
        try:
            types,own,invalid=scan_records(p,len(h.masters));a.records=dict(types);a.own_records=len(own);a.own_out_of_range=sum(x>0xfff for x in own);a.own_below_800=sum(x<0x800 for x in own);a.highest_own_id=f'0x{max(own,default=0):06X}'
            if invalid:a.reasons.append(_('FormID dei record non validi, doppi o non risolvibili','invalid, duplicate or unresolvable record FormIDs'))
            if a.own_out_of_range:a.reasons.append(_('FormID propri oltre il limite dei plugin light (0xFFF)','own FormIDs exceed 12-bit light slot range (0xFFF)'))
            if own:a.reasons.append(_('record nuovi: riferimenti esterni non escludibili; niente compattazione automatica','new records: external references cannot be ruled out; no automatic compaction'))
            if not types:a.reasons.append(_('plugin vuoto','empty plugin'))
            sensitive=sorted(set(types)&SENSITIVE)
            if sensitive:a.reasons.append(_('tipi di record delicati: ','sensitive record types: ')+', '.join(sensitive))
            outside_wl=sorted(set(types)-ALLOWED)
            if outside_wl:a.reasons.append(_('tipi di record fuori dall elenco sicuro: ','record types outside strict whitelist: ')+', '.join(outside_wl))
        except (OSError,ValueError,struct.error) as e:a.reasons.append(_('errore di lettura dei record: ','record parse error: ')+str(e))
        if a.status=='ALREADY_LIGHT':
            if a.own_out_of_range or any(('parse error' in x or 'errore di lettura' in x or 'invalid, duplicate' in x or 'non validi, doppi' in x) for x in a.reasons):a.status='LIGHT_REVIEW'
        elif not a.reasons:a.status='CANDIDATE_OVERRIDE_ONLY'
        self._r88(key,p,h,a,types,race_name)
        self._registry(p,a)
        return a

    FACEGEN_DIRS=('Meshes/Actors/Character/FaceGenData/FaceGeom','Textures/Actors/Character/FaceCustomization')
    def facegen(self,name:str) -> list[str]:
        """FaceGen files are looked up by plugin name + FormID: ESL/compaction mistakes give dark faces."""
        return [d for d in self.FACEGEN_DIRS if (self.data/d/name).is_dir()]

    def _r88(self,key,p,h,a,types,race_name):
        if key not in self.r88:return
        if p.suffix.lower()=='.esp' and h.flags&ESL:
            risks=[]
            face=sorted(set(types)&R88_FACE_RISK)
            if face:risks.append(_('record di volti/razze ','face/race records ')+', '.join(face))
            if a.preset_refs:risks.append(_('preset LooksMenu','LooksMenu presets'))
            if self.facegen(p.name):risks.append(_('dati FaceGen','FaceGen data'))
            if a.dependents:risks.append(_('plugin che dipendono da lui','dependent plugins'))
            if race_name:risks.append(_('nome file da razza personalizzata','custom race filename'))
            if a.own_out_of_range:risks.append(_('FormID oltre 0xFFF','FormIDs over 0xFFF'))
            if risks:
                a.status='R88_RISK'
                a.reasons.insert(0,_('flag ESL messo da R88 ESLify, con rischio: ','ESL flag set by R88 ESLify with risk: ')+'; '.join(risks)+' -> use r88-unflag')
                a.r88='flagged, RISK'
            else:
                a.reasons.insert(0,_('flag ESL messo da R88 ESLify (nessun fattore di rischio noto)','ESL flag set by R88 ESLify (no known risk factor found)'))
                a.r88='flagged'
        else:
            a.r88=_('nel log di R88 ma senza flag ESL (già sistemato o sostituito)','listed in R88 log, ESL flag absent (already reverted or replaced)')

    def _registry(self,p,a):
        if not self.registry:return
        entries=self.registry.for_plugin(p.name)
        if not entries:return
        last=entries[-1]
        try:
            what=self.registry.known_hashes(p.name).get(sha256(p),_('modificato fuori da OGD dopo l ultima operazione','changed outside OGD after last action'))
        except OSError as e:what=f'hash error: {e}'
        a.ogd_registry=f"{len(entries)} action(s), last {last['action']} {last['time'][:10]}; current file = {what}"

# --------------------------------------------------------------------------- normal plugin slots

def plugins_txt() -> Path|None:
    base=os.environ.get('LOCALAPPDATA')
    return Path(base)/'Fallout4'/'plugins.txt' if base else None

def _name_lines(p:Path) -> list[str]:
    raw=p.read_bytes()
    try:text=raw.decode('utf-8-sig')
    except UnicodeDecodeError:text=raw.decode('cp1252',errors='replace')
    return [x.strip().lower() for x in text.splitlines() if x.strip()]

def loaded_plugins(ctx:Context) -> tuple[set[str],bool]:
    """Installed plugins the game loads. False = plugins.txt not found: worst case, all count as loaded."""
    p=plugins_txt()
    if p is None or not p.is_file():return set(ctx.files),False
    names=IMPLICIT|{x[1:].strip() for x in _name_lines(p) if x.startswith('*')}
    ccc=ctx.data.parent/'Fallout4.ccc'
    if ccc.is_file():names|=set(_name_lines(ccc))
    return names&set(ctx.files),True

def is_light(ctx:Context,key:str) -> bool:
    return key.endswith('.esl') or (key in ctx.headers and bool(ctx.headers[key].flags&ESL))

def normal_slots(ctx:Context) -> tuple[int,bool]:
    """(normal slots in use, plugins.txt found)"""
    loaded,known=loaded_plugins(ctx)
    return sum(not is_light(ctx,k) for k in loaded),known

def slots_text(used:int,known:bool) -> str:
    return _(f'Plugin normali attivi: {used} su {NORMAL_LIMIT}',f'Active normal plugins: {used} of {NORMAL_LIMIT}')+('' if known else _(' (plugins.txt non trovato: conto tutti quelli installati)',' (plugins.txt not found: counting every installed one)'))

def load_summary(ctx:Context) -> str:
    loaded,_known=loaded_plugins(ctx);light=sum(is_light(ctx,k) for k in loaded)
    return _(f'Plugin light (ESL) attivi: {light} su {LIGHT_LIMIT} | totale caricati: {len(loaded)}',f'Active light plugins (ESL): {light} of {LIGHT_LIMIT} | total loaded: {len(loaded)}')

def over_limit_warning(data:Path) -> str:
    """Fresh count after a restore; empty string when within the limit."""
    used,known=normal_slots(Context(data))
    if used<=NORMAL_LIMIT:return ''
    return _('ATTENZIONE: oltre il limite. ','WARNING: over the limit. ')+slots_text(used,known)+_('. Prima di avviare il gioco disattiva qualche plugin.','. Disable some plugins before starting the game.')

# --------------------------------------------------------------------------- safety helpers

_VORTEX_WARNED=False

def running_blockers() -> list[str]:
    """Return blocking processes (game, xEdit, CK) currently running. Windows only."""
    if os.name!='nt':return []
    try:
        out=subprocess.run(['tasklist','/FO','CSV','/NH'],capture_output=True,text=True,timeout=20,errors='replace').stdout
    except (OSError,subprocess.SubprocessError):
        print(_('AVVISO: impossibile controllare i processi aperti; assicurati che Fallout 4 / FO4Edit / CK siano chiusi.','WARNING: cannot check running programs; make sure Fallout 4 / FO4Edit / CK are closed.'),file=sys.stderr,flush=True)
        return []
    found=set();vortex=False
    for line in out.splitlines():
        name=line.split('","')[0].strip('"').lower()
        if name in BLOCKING_PROCESSES:found.add(name)
        if name=='vortex.exe':vortex=True
    global _VORTEX_WARNED
    if vortex and not found and not _VORTEX_WARNED:
        _VORTEX_WARNED=True
        print(_('AVVISO: Vortex è aperto. Non fare Deploy finché OGD lavora; i plugin collegati da Vortex vengono corretti anche nella sua cartella.','WARNING: Vortex is open. Do not Deploy while OGD works; plugins linked by Vortex are fixed in its folder too.'),file=sys.stderr,flush=True)
    return sorted(found)

def check_not_running():
    busy=running_blockers()
    if busy:raise RuntimeError(_('Chiudi questi programmi prima di scrivere in Data: ','Close these programs before writing into Data: ')+', '.join(busy))

def make_backup(ctx:Context,key:str,backups:Path,registry:Registry,reason:str) -> dict:
    """Copy the current Data plugin to backups/<timestamp>_<name>/ with a verified manifest."""
    p=ctx.files[key]
    if not outside(backups,ctx.data):raise RuntimeError(_('La cartella dei backup deve stare fuori da Data','Backup folder must be outside the live Data directory'))
    stamp=datetime.now().strftime('%Y%m%d-%H%M%S-%f')  # microseconds: names sort in creation order
    folder=backups.resolve()/f'{stamp}_{p.name}'
    while folder.exists():
        time.sleep(0.001);stamp=datetime.now().strftime('%Y%m%d-%H%M%S-%f');folder=backups.resolve()/f'{stamp}_{p.name}'
    folder.mkdir(parents=True)
    blob=p.read_bytes(); digest=hashlib.sha256(blob).hexdigest()
    dst=folder/p.name
    with dst.open('xb') as f:f.write(blob);f.flush();os.fsync(f.fileno())
    if sha256(dst)!=digest:raise RuntimeError(_(f'Verifica del backup fallita: {dst}',f'Backup verification failed: {dst}'))
    flags=struct.unpack_from('<I',blob,8)[0] if len(blob)>=12 else 0
    manifest={'plugin':p.name,'sha256':digest,'size':len(blob),'flags':hex(flags),'source':str(p),'created':datetime.now().isoformat(timespec='microseconds'),'reason':reason,'tool':f'{VERSION} {BUILD}'}
    atomic_write_json(folder/'manifest.json',manifest)
    registry.add(action='backup',plugin=p.name,sha256_before=digest,flags_before=hex(flags),backup=str(folder),note=reason)
    return {'backup':str(folder),**manifest}

def list_backups(backups:Path,plugin:str|None=None) -> list[dict]:
    out=[]
    if not backups.is_dir():return out
    for m in sorted(backups.glob('*/manifest.json')):
        try:info=json.loads(m.read_text(encoding='utf-8'))
        except (OSError,ValueError):continue
        if plugin and info.get('plugin','').lower()!=plugin.lower():continue
        out.append({'id':m.parent.name,'folder':str(m.parent),**info})
    return sorted(out,key=lambda b:(str(b.get('created','')),b['id']))  # oldest -> newest

def hardlinked(p:Path) -> bool:
    try:return p.exists() and os.stat(p).st_nlink>1
    except OSError:return False

def friendly(e:Exception) -> str:
    if isinstance(e,PermissionError):return _(f'file in uso o protetto: chiudi Vortex, FO4Edit o altri programmi che lo usano e riprova ({e.strerror})',f'file in use or protected: close Vortex, FO4Edit or other programs using it and retry ({e.strerror})')
    return str(e)

def replace_in_data(ctx:Context,name:str,blob:bytes) -> Path:
    """Put `blob` at Data/name.
    Normal file: temp file in Data, fsync, verify, atomic os.replace.
    Hardlink (Vortex deploy): written IN PLACE so the link and the Vortex staging copy
    get the same content - otherwise a later Vortex deploy would bring the old file back.
    A verified backup always exists before this is called."""
    target=ctx.data/name
    if hardlinked(target):
        with target.open('r+b') as f:f.write(blob);f.truncate();f.flush();os.fsync(f.fileno())
        if target.read_bytes()!=blob:raise RuntimeError(_(f'Verifica dopo la scrittura fallita: {target}',f'Post-write verification failed: {target}'))
        return target
    tmp=ctx.data/(name+'.ogdtmp')
    if tmp.exists():tmp.unlink()
    with tmp.open('xb') as f:f.write(blob);f.flush();os.fsync(f.fileno())
    if tmp.read_bytes()!=blob:tmp.unlink();raise RuntimeError(_('Verifica del file temporaneo fallita','Temporary file verification failed'))
    try:os.replace(tmp,target)  # note: breaks a Vortex hardlink, the staging copy is NOT changed
    except OSError:
        tmp.unlink(missing_ok=True);raise
    if target.read_bytes()!=blob:raise RuntimeError(_(f'Verifica dopo la scrittura fallita: {target}',f'Post-write verification failed: {target}'))
    return target

# --------------------------------------------------------------------------- actions

def make_copy(ctx:Context,key:str,out:Path,registry:Registry|None=None,backups:Path|None=None,install:bool=False,check_running:bool=True)->dict:
    a=ctx.audit(key)
    if ctx.errors:raise RuntimeError(_('Alcuni header non si leggono: dipendenze non del tutto note. Conversione rifiutata.','Some plugin headers could not be read; dependencies not fully known. Refusing conversion.'))
    if a.status!='CANDIDATE_OVERRIDE_ONLY':raise RuntimeError(f'{a.name}: {a.status}: '+ '; '.join(a.reasons))
    p=ctx.files[key]; out=out.resolve()
    if not outside(out,ctx.data):raise RuntimeError(_('La cartella di uscita deve stare fuori da Data','Output must be outside live Data directory'))
    out.mkdir(parents=True,exist_ok=True); dst=out/p.name
    if dst.exists():raise FileExistsError(dst)
    if install and not (registry and backups):raise RuntimeError('install needs registry and backup folder')
    if install and check_running:check_not_running()
    backup=make_backup(ctx,key,backups,registry,'automatic, before make-copy'+(' --install' if install else ''))['backup'] if registry and backups else None
    before=p.read_bytes(); old=struct.unpack_from('<I',before,8)[0]; after=bytearray(before);struct.pack_into('<I',after,8,old|ESL)
    assert len(before)==len(after) and before[:8]==after[:8] and before[12:]==after[12:]
    # Exclusive creation; source is never edited. On failure retain output for inspection.
    with dst.open('xb') as f:f.write(after);f.flush();os.fsync(f.fileno())
    if dst.read_bytes()!=after or p.read_bytes()!=before or not get_header(dst).flags&ESL:raise RuntimeError(_('Verifica dopo la scrittura fallita','Post-write verification failed'))
    res={'plugin':p.name,'source_sha256':hashlib.sha256(before).hexdigest(),'copy_sha256':sha256(dst),'old_flags':hex(old),'new_flags':hex(old|ESL),'output':str(dst),'source_unchanged':True,'backup':backup,'installed':False}
    if install:replace_in_data(ctx,p.name,bytes(after));res['installed']=True;res['source_unchanged']=False
    if registry:registry.add(action='make-copy'+('-install' if install else ''),plugin=p.name,sha256_before=res['source_sha256'],sha256_after=res['copy_sha256'],flags_before=res['old_flags'],flags_after=res['new_flags'],output=str(dst),backup=backup)
    return res

def r88_unflag(ctx:Context,key:str,out:Path,registry:Registry,backups:Path,install:bool=False,check_running:bool=True,ignore_limit:bool=False)->dict:
    """Clear the ESL bit (0x200) that R88 set. Only byte 9-12 flag field changes.
    Writes a staged copy outside Data; with install=True also replaces the Data file
    after a verified backup."""
    p=ctx.files[key]; h=ctx.headers.get(key)
    if h is None:raise RuntimeError(_(f'{p.name}: header illeggibile: {ctx.errors.get(key)}',f'{p.name}: header not readable: {ctx.errors.get(key)}'))
    if p.suffix.lower()!='.esp':raise RuntimeError(_(f'{p.name}: solo i file .esp possono avere il flag ESL di R88 (un .esl è light per estensione)',f'{p.name}: only .esp files can carry an R88 ESL flag (an .esl is light by extension)'))
    if not h.flags&ESL:raise RuntimeError(_(f'{p.name}: flag ESL assente, niente da fare',f'{p.name}: ESL flag not set, nothing to do'))
    if key not in ctx.r88:raise RuntimeError(_(f'{p.name}: non è nel log {ctx.r88_log}; lo lascio stare (il flag ESL può essere una scelta dell autore)',f'{p.name}: not listed in {ctx.r88_log}; refusing (the ESL flag may be the author\'s choice)'))
    out=out.resolve()
    if not outside(out,ctx.data):raise RuntimeError(_('La cartella di uscita deve stare fuori da Data','Output must be outside live Data directory'))
    out.mkdir(parents=True,exist_ok=True); dst=out/p.name
    if dst.exists():raise FileExistsError(dst)
    if install and check_running:check_not_running()
    if install and not ignore_limit:
        loaded=loaded_plugins(ctx)[0];used,known=normal_slots(ctx)
        if key in loaded and used>=NORMAL_LIMIT:raise RuntimeError(_(f'{p.name}: togliere il flag ESL supererebbe il limite. ',f'{p.name}: removing the ESL flag would exceed the limit. ')+slots_text(used,known)+_('. Disattiva prima qualche plugin.','. Disable some plugins first.'))
    backup=make_backup(ctx,key,backups,registry,'automatic, before r88-unflag'+(' --install' if install else ''))
    before=p.read_bytes(); old=struct.unpack_from('<I',before,8)[0]; after=bytearray(before);struct.pack_into('<I',after,8,old&~ESL)
    assert len(before)==len(after) and before[:8]==after[:8] and before[12:]==after[12:]
    with dst.open('xb') as f:f.write(after);f.flush();os.fsync(f.fileno())
    if dst.read_bytes()!=after or get_header(dst).flags&ESL:raise RuntimeError(_('Verifica dopo la scrittura fallita','Post-write verification failed'))
    res={'plugin':p.name,'source_sha256':hashlib.sha256(before).hexdigest(),'copy_sha256':sha256(dst),'old_flags':hex(old),'new_flags':hex(old&~ESL),'output':str(dst),'backup':backup['backup'],'installed':False}
    if install:
        replace_in_data(ctx,p.name,bytes(after));res['installed']=True
    registry.add(action='r88-unflag'+('-install' if install else ''),plugin=p.name,sha256_before=res['source_sha256'],sha256_after=res['copy_sha256'],flags_before=res['old_flags'],flags_after=res['new_flags'],output=str(dst),backup=backup['backup'])
    return res

def r88_targets(ctx:Context,risk_only:bool=False) -> list[str]:
    """Plugins listed in the R88 log that are .esp and still carry the ESL flag."""
    keys=[k for k in sorted(ctx.r88) if k in ctx.files and k in ctx.headers
          and ctx.files[k].suffix.lower()=='.esp' and ctx.headers[k].flags&ESL]
    if risk_only:keys=[k for k in keys if ctx.audit(k).status=='R88_RISK']
    return keys

R88_FIXER_NOTE=(_("R88 ESLify di Ruddy88 e' stato creato per la versione precedente di Fallout 4: il problema non e' colpa sua. "
    "Fallout 4 Anniversary Edition e' piu' recente e R88 non e' ancora stato aggiornato, quindi alcuni plugin che ha marcato ESL "
    "possono dare problemi (per esempio dark face o preset LooksMenu che non si caricano). "
    "R88 Fixer toglie solo il flag ESL messo da R88 (i FormID non vengono toccati), fa un backup di ogni file "
    "e si puo' annullare tutto insieme dalla voce Ripristino. I salvataggi fatti con i plugin marcati ESL potrebbero "
    "comunque richiedere di riapplicare i preset da LooksMenu, e gli oggetti aggiunti da quei plugin possono sparire. "
    f"Fallout 4 carica al massimo {NORMAL_LIMIT} plugin normali: se non ci sono posti liberi, i restanti rimangono ESL.","R88 ESLify by Ruddy88 was made for the previous version of Fallout 4: the problem is not its fault. "
    "Fallout 4 Anniversary Edition is newer and R88 has not been updated yet, so some plugins it flagged ESL "
    "can cause problems (for example dark faces or LooksMenu presets that do not load). "
    "R88 Fixer removes only the ESL flag set by R88 (FormIDs are not touched), backs up every file "
    "and everything can be undone at once from Restore. Saves made with the ESL-flagged plugins may "
    "still need the LooksMenu presets to be reapplied, and objects added by those plugins may disappear from them. "
    f"Fallout 4 loads at most {NORMAL_LIMIT} normal plugins: when no slot is free the remaining ones stay ESL."))

def r88_status(ctx:Context) -> dict:
    """Overview of what R88 left in this Data folder."""
    listed=sorted(ctx.r88)
    flagged=r88_targets(ctx);risky=r88_targets(ctx,True)
    return {'log_present':ctx.r88_info['present'],'listed':len(listed),
            'not_installed':[k for k in listed if k not in ctx.files],
            'already_fixed':[ctx.files[k].name for k in listed if k in ctx.files and k not in flagged],
            'flagged':[ctx.files[k].name for k in flagged],'risky':[ctx.files[k].name for k in risky]}

def r88_unflag_all(ctx:Context,out:Path,registry:Registry,backups:Path,install:bool=False,risk_only:bool=False,stream=None,ignore_limit:bool=False)->dict:
    """Batch version of r88_unflag: every R88-flagged .esp in one run.
    With install, active plugins are un-flagged only while normal slots are free (at-risk ones first).
    One plugin failing does not stop the others; a summary (also saved as
    r88_unflag_report.json in the output folder) lists what was done."""
    stream=stream or sys.stdout
    def say(msg):print(msg,file=stream,flush=True)
    keys=r88_targets(ctx,risk_only)
    out=out.resolve()
    if not outside(out,ctx.data):raise RuntimeError(_('La cartella di uscita deve stare fuori da Data','Output must be outside live Data directory'))
    if install:check_not_running()  # once, before touching anything
    skipped=[]
    if install:
        loaded=loaded_plugins(ctx)[0];used,known=normal_slots(ctx);say(slots_text(used,known));say(load_summary(ctx))
        if not ignore_limit:
            risky=set(r88_targets(ctx,True));active=sorted((k for k in keys if k in loaded),key=lambda k:k not in risky)
            left=set(active[max(0,NORMAL_LIMIT-used):]);skipped=[ctx.files[k].name for k in keys if k in left];keys=[k for k in keys if k not in left]
        for name in skipped:say(_(f'SALTATO  {name}: non ci sono posti normali liberi, resta ESL',f'SKIPPED  {name}: no free normal slot, stays ESL'))
        if skipped:say(_(f'Limite di {NORMAL_LIMIT} plugin normali: {len(skipped)} plugin lasciati com erano. Disattiva o rendi ESL altri plugin, poi rilancia.',f'Normal plugin limit of {NORMAL_LIMIT}: {len(skipped)} plugins left as they were. Disable other plugins or make them ESL, then run again.'))
        moved=[ctx.files[k].name for k in keys if k in loaded and ctx.audit(k).own_records]
        if moved:say(_('ATTENZIONE ai salvataggi: questi plugin aggiungono oggetti nuovi e senza flag ESL i loro ID cambiano. Nei salvataggi fatti finora quegli oggetti possono sparire: ','WARNING about saves: these plugins add new objects and their IDs change without the ESL flag. In existing saves those objects may disappear: ')+', '.join(moved))
    say(_(f"Plugin R88 con flag ESL da sistemare: {len(keys)}",f"R88 plugins with an ESL flag to fix: {len(keys)}")+(' (solo R88_RISK)' if risk_only else '')+(_(' - installazione in Data',' - installing into Data') if install else _(' - solo copie fuori da Data',' - copies outside Data only')))
    done=[];failed=[];t0=time.perf_counter();width=len(str(len(keys) or 1))
    for i,k in enumerate(keys,1):
        try:
            r=r88_unflag(ctx,k,out,registry,backups,install,check_running=False,ignore_limit=True)  # limit already handled above
            done.append(r);say(f"[{i:>{width}}/{len(keys)}] OK      {r['plugin']}  {r['old_flags']} -> {r['new_flags']}"+('  (installato)' if r['installed'] else ''))
        except (OSError,ValueError,RuntimeError) as e:
            failed.append({'plugin':ctx.files[k].name,'error':friendly(e)});say(f"[{i:>{width}}/{len(keys)}] {_('ERRORE','ERROR ')}  {ctx.files[k].name}: {friendly(e)}")
    report={'time':now(),'tool':f'{VERSION} {BUILD}','install':install,'risk_only':risk_only,'total':len(keys),'ok':len(done),'failed':failed,'skipped_limit':skipped,'done':done,'seconds':round(time.perf_counter()-t0,2)}
    if keys:
        out.mkdir(parents=True,exist_ok=True);atomic_write_json(out/'r88_unflag_report.json',report)
    say(_(f"Fatti: {len(done)}  Errori: {len(failed)}  Tempo: {report['seconds']}s",f"Done: {len(done)}  Errors: {len(failed)}  Time: {report['seconds']}s")+(f"  Report: {out/'r88_unflag_report.json'}" if keys else ''))
    if done:
        say(_(f'In parole semplici: a {len(done)} plugin è stato tolto il flag ESL di R88',f'In plain words: the R88 ESL flag was removed from {len(done)} plugins')+(_(' direttamente in Data.',' directly in Data.') if install else _('; Data NON è stata toccata, le copie corrette sono in ','; Data was NOT touched, the fixed copies are in ')+str(out)))
        say(_(f'Prima di toccarli ho salvato un backup di ognuno in: {Path(backups).resolve()}',f'Before touching them a backup of each was saved in: {Path(backups).resolve()}'))
        say(UNDO_HINT)
    if failed:say(_('I plugin con ERRORE sono rimasti come prima: leggi il motivo sulla loro riga.','Plugins with ERROR were left as they were: read the reason on their line.'))
    if not keys and not skipped:say(_('In parole semplici: nessun plugin ha ancora il flag messo da R88, quindi non c era niente da fare. Nessun file modificato.','In plain words: no plugin still has the flag set by R88, so there was nothing to do. No file changed.'))
    return report

def restore(ctx:Context,plugin:str,backups:Path,registry:Registry,backup_id:str|None=None,check_running:bool=True)->dict:
    """Put a verified backup back into Data. The current Data file is backed up first."""
    found=list_backups(backups,plugin)
    if backup_id:found=[b for b in found if b['id']==backup_id]
    if not found:raise RuntimeError(_(f'Nessun backup trovato per {plugin}',f'No backup found for {plugin}')+(_(f' con id {backup_id}',f' with id {backup_id}') if backup_id else ''))
    b=found[-1]; name=b['plugin']
    src=Path(b['folder'])/name
    if Path(name).name!=name or Path(name).suffix.lower() not in EXTENSIONS:raise RuntimeError('invalid plugin name in manifest')
    blob=src.read_bytes()
    if hashlib.sha256(blob).hexdigest()!=b['sha256']:raise RuntimeError(_(f'Backup rovinato (impronta sha256 diversa): {src}',f'Backup is damaged (sha256 mismatch): {src}'))
    if check_running:check_not_running()
    key=name.lower(); pre=None; current=None
    if key in ctx.files:
        current=sha256(ctx.files[key])
        if current==b['sha256']:return {'plugin':name,'restored_from':b['folder'],'changed':False,'note':_('Il file in Data è già identico al backup','Data file already identical to the backup')}
        pre=make_backup(ctx,key,backups,registry,f"automatic, before restore of {b['id']}")['backup']
    target=replace_in_data(ctx,name,blob)
    registry.add(action='restore',plugin=name,sha256_before=current,sha256_after=b['sha256'],backup=b['folder'],pre_restore_backup=pre)
    return {'plugin':name,'restored_from':b['folder'],'target':str(target),'sha256':b['sha256'],'pre_restore_backup':pre,'changed':True}

def find_unflag_reports(root:Path=TOOL_DIR,installed_only:bool=True) -> list[Path]:
    """Batch reports written by r88_unflag_all, newest first."""
    out=[]
    for rp in [*root.glob('R88_Unflagged_*/r88_unflag_report.json'),*root.glob('OGD_Elsify_*/ogd_elsify_report.json')]:
        try:info=json.loads(rp.read_text(encoding='utf-8'))
        except (OSError,ValueError):continue
        if info.get('done') and (info.get('install') or not installed_only):out.append(rp)
    return sorted(out,key=lambda r:r.stat().st_mtime,reverse=True)

def undo_conflicts(ctx:Context,report:Path) -> dict[str,str]:
    """Plugins of a batch run whose Data file is no longer the one OGD left (key -> reason).
    Putting the old backup back would downgrade an updated mod or bring a removed one back."""
    ours=defaultdict(set);names={};out={}
    for d in json.loads(Path(report).read_text(encoding='utf-8')).get('done',[]):
        if d.get('backup'):names[d['plugin'].lower()]=d['plugin'];ours[d['plugin'].lower()]|={d.get('copy_sha256'),d.get('source_sha256')}
    for key,name in names.items():
        p=ctx.data/name
        if not p.is_file():out[key]=_('non è più installato','no longer installed')
        elif sha256(p) not in ours[key]:out[key]=_('è cambiato dopo l operazione (mod aggiornata?)','changed after the operation (mod updated?)')
    return out

def restore_batch(ctx:Context,report:Path,backups:Path,registry:Registry,stream=None,force:bool=False)->dict:
    """Undo a whole r88-unflag --all --install run: every plugin goes back to the
    backup taken just before that run (each current file is backed up again first).
    Files changed or removed since that run are left alone unless force=True."""
    stream=stream or sys.stdout
    def say(msg):print(msg,file=stream,flush=True)
    info=json.loads(Path(report).read_text(encoding='utf-8'))
    # Newest change first: if a file was touched twice, it ends at the oldest backup = state before the run.
    items=[d for d in reversed(info.get('done',[])) if d.get('backup')]
    check_not_running()
    conflicts={} if force else undo_conflicts(ctx,report)
    skipped=[ctx.files[k].name if k in ctx.files else next(d['plugin'] for d in items if d['plugin'].lower()==k) for k in conflicts]
    items=[d for d in items if d['plugin'].lower() not in conflicts]
    say(_(f'Ripristino in blocco da {report}: {len(items)} plugin',f'Batch restore from {report}: {len(items)} plugins'))
    for name,why in zip(skipped,conflicts.values()):say(_(f'SALTATO  {name}: {why}. Lo lascio com è adesso.',f'SKIPPED  {name}: {why}. Left as it is now.'))
    done=[];failed=[];width=len(str(len(items) or 1))
    for i,d in enumerate(items,1):
        try:
            r=restore(ctx,d['plugin'],backups,registry,Path(d['backup']).name,check_running=False)
            done.append(r);say(f"[{i:>{width}}/{len(items)}] OK      {d['plugin']}"+('' if r['changed'] else _('  (era già uguale al backup)','  (already identical to the backup)')))
        except (OSError,ValueError,RuntimeError) as e:
            failed.append({'plugin':d['plugin'],'error':friendly(e)});say(f"[{i:>{width}}/{len(items)}] {_('ERRORE','ERROR ')}  {d['plugin']}: {friendly(e)}")
    say(_(f'Ripristinati: {len(done)}  Saltati: {len(skipped)}  Errori: {len(failed)}',f'Restored: {len(done)}  Skipped: {len(skipped)}  Errors: {len(failed)}'))
    if skipped:say(_('Se vuoi comunque la versione vecchia di un plugin SALTATO: pulsante RIPRISTINA UN PLUGIN (o menu [8] -> [2]) e scegli il backup.','If you still want the old version of a SKIPPED plugin: button RESTORE A PLUGIN (or menu [8] -> [2]) and pick the backup.'))
    if done:say(_(f'In parole semplici: {len(done)} plugin sono tornati com erano prima di quell operazione.',f'In plain words: {len(done)} plugins are back as they were before that operation.'))
    if failed:say(_('I plugin con ERRORE non sono stati rimessi: leggi il motivo sulla loro riga e riprova.','Plugins with ERROR were not restored: read the reason on their line and retry.'))
    warning=over_limit_warning(ctx.data)
    if warning:say(warning)
    return {'report':str(report),'total':len(items),'ok':len(done),'skipped':skipped,'failed':failed}

ELSIFY_HELP=(
_("COS'E' OGD ELSIFY (spiegazione per chi inizia)\n"
"Fallout 4 carica al massimo circa 254 plugin normali (.esp/.esm). I plugin 'light' (ESL) non occupano quei "
"posti: stanno tutti insieme in uno spazio speciale che ne contiene fino a 4096. Rendere ESL i plugin adatti "
"lascia quindi posto per altre mod. Farlo sui plugin sbagliati pero' puo' creare problemi (volti scuri, "
"preset che non si caricano).\n\n"
"OGD Elsify fa tutto da solo, in quest'ordine:\n"
"  1. controlla tutti i plugin senza modificarli (audit, con report);\n"
"  2. prima di toccare un file ne salva sempre una copia di sicurezza;\n"
"  3. R88 Fixer: toglie il flag ESL che R88 ha messo, cosi' quei plugin tornano come in origine;\n"
"  4. rende ESL solo i plugin che il controllo giudica sicuri (solo modifiche a oggetti gia' esistenti: "
"niente razze, volti, NPC, nuovi oggetti, preset o file che dipendono da loro);\n"
"  5. scrive un riepilogo di tutto quello che ha fatto.\n\n"
"Se qualcosa non ti piace: menu [8] Ripristino -> [1] e torna tutto com'era, in un colpo solo.\n"
"Prima di iniziare chiudi Fallout 4, FO4Edit e il Creation Kit. Dopo, prova il gioco con un salvataggio di prova.","WHAT IS OGD ELSIFY (explained for beginners)\n"
"Fallout 4 loads at most about 254 normal plugins (.esp/.esm). 'Light' plugins (ESL) do not use those "
"slots: they all share a special space that holds up to 4096. Making suitable plugins ESL "
"frees slots for other mods. Doing it on the wrong plugins can cause problems (dark faces, "
"presets that do not load).\n\n"
"OGD Elsify does everything by itself, in this order:\n"
"  1. checks all plugins without changing them (audit, with report);\n"
"  2. always saves a backup copy before touching a file;\n"
"  3. R88 Fixer: removes the ESL flag set by R88, so those plugins are back as originally made;\n"
"  4. makes ESL only the plugins the check judges safe (only edits to existing objects: "
"no races, faces, NPCs, new objects, presets or files that depend on them);\n"
"  5. writes a summary of everything it did.\n\n"
"If you do not like something: menu [8] Restore -> [1] and everything is back, in one go.\n"
"Before starting close Fallout 4, FO4Edit and the Creation Kit. Afterwards, test the game with a test save."))

def ogd_elsify(data:Path,registry:Registry,backups:Path,root:Path=TOOL_DIR,stream=None) -> dict:
    """One-click run: audit, R88 Fixer, ESL for safe candidates, all installed in Data
    with a backup of every touched file and a single report usable by restore-batch."""
    stream=stream or sys.stdout
    def say(msg=''):print(msg,file=stream,flush=True)
    check_not_running()
    stamp=datetime.now().strftime('%Y%m%d-%H%M%S')
    folder=(root/f'OGD_Elsify_{stamp}').resolve()
    say(_('== Passo 1/4: controllo di tutti i plugin (solo lettura) ==','== Step 1/4: checking all plugins (read only) =='))
    ctx=Context(data,registry)
    if not outside(folder,ctx.data):raise RuntimeError(_('La cartella di OGD Elsify deve stare fuori da Data','OGD Elsify folder must be outside Data'))
    if ctx.errors:raise RuntimeError(_('Alcuni plugin hanno header illeggibili: OGD Elsify si ferma, nessun file toccato. ','Some plugins have unreadable headers: OGD Elsify stops, no file touched. ')+', '.join(ctx.errors))
    run_audit(ctx,folder/'audit_prima',verbose=True,stream=stream)
    say();say(_('== Passo 2/4: R88 Fixer ==','== Step 2/4: R88 Fixer =='))
    r88=r88_unflag_all(ctx,folder/'R88_Fixer',registry,backups,install=True,stream=stream) if r88_targets(ctx) else None
    if r88 is None:say(_('Nessun plugin con flag ESL messo da R88: niente da sistemare.','No plugin with an ESL flag set by R88: nothing to fix.'))
    say();say(_('== Passo 3/4: ESL per i plugin sicuri ==','== Step 3/4: ESL for safe plugins =='))
    ctx=Context(data,registry)  # Data may have changed in step 2
    # Never re-ESL a plugin listed in the R88 log (fixed now or reverted earlier by the user):
    # it may have been un-flagged on purpose. Listed as skipped, the user decides (menu [6]).
    allc=[k for k in sorted(ctx.files) if ctx.audit(k).status=='CANDIDATE_OVERRIDE_ONLY']
    skipped=[ctx.files[k].name for k in allc if k in ctx.r88]
    cand=[k for k in allc if k not in ctx.r88]
    for n in skipped:say(_(f'SALTATO  {n}: è nel log di R88, non lo rendo ESL in automatico (decidi tu dalla voce [6])',f'SKIPPED  {n}: it is in the R88 log, not made ESL automatically (your choice, menu [6])'))
    done=list(r88['done']) if r88 else [];failed=list(r88['failed']) if r88 else [];esl=[]
    if not cand:say(_('Nessun altro plugin candidato sicuro.','No other safe candidate plugin.'))
    for i,k in enumerate(cand,1):
        try:
            r=make_copy(ctx,k,folder/'ESL',registry,backups,install=True,check_running=False)
            esl.append(r);done.append(r);say(f"[{i}/{len(cand)}] ESL OK   {r['plugin']}  {r['old_flags']} -> {r['new_flags']}")
        except (OSError,ValueError,RuntimeError) as e:
            failed.append({'plugin':ctx.files[k].name,'error':friendly(e)});say(f'[{i}/{len(cand)}] {_("ERRORE","ERROR ")}   {ctx.files[k].name}: {friendly(e)}')
    say();say(_('== Passo 4/4: riepilogo ==','== Step 4/4: summary =='))
    report={'time':now(),'tool':f'{VERSION} {BUILD}','install':True,'r88_fixed':[d['plugin'] for d in (r88['done'] if r88 else [])],
            'esl_made':[d['plugin'] for d in esl],'skipped_r88_listed':skipped,'skipped_limit':r88['skipped_limit'] if r88 else [],'failed':failed,'done':done,'folder':str(folder)}
    atomic_write_json(folder/'ogd_elsify_report.json',report)
    end=Context(data);say(slots_text(*normal_slots(end)));say(load_summary(end))
    say(_(f"R88 Fixer: {len(report['r88_fixed'])} plugin sistemati",f"R88 Fixer: {len(report['r88_fixed'])} plugins fixed"))
    say(_(f"Nuovi ESL: {len(esl)}",f"New ESL: {len(esl)}")+(' -> '+', '.join(report['esl_made']) if esl else ''))
    if skipped:say(_(f"Saltati perché nel log di R88: {len(skipped)} -> ",f"Skipped because in the R88 log: {len(skipped)} -> ")+', '.join(skipped))
    if report['skipped_limit']:say(_(f"Rimasti ESL per il limite dei plugin normali: {len(report['skipped_limit'])} -> ",f"Still ESL because of the normal plugin limit: {len(report['skipped_limit'])} -> ")+', '.join(report['skipped_limit']))
    say(_(f'Errori: {len(failed)}',f'Errors: {len(failed)}'))
    for f in failed:say(f"   - {f['plugin']}: {f['error']}")
    say(f"Report: {folder/'ogd_elsify_report.json'}")
    if done:say(_("Per annullare tutto: pulsante ANNULLA UN'OPERAZIONE, oppure menu [8] Ripristino -> [1].",'To undo everything: button UNDO AN OPERATION, or menu [8] Restore -> [1].'))
    return report

def run_audit(ctx:Context,output:Path,verbose:bool=True,stream=None) -> dict:
    stream=stream or sys.stdout
    target=output.resolve()
    if not outside(target,ctx.data):raise RuntimeError(_('La cartella del report deve stare fuori da Data','report output must be outside Data'))
    for name in ('audit.json','audit.csv'):
        if (target/name).exists():raise FileExistsError(target/name)  # checked BEFORE the long scan
    def say(msg):print(msg,file=stream,flush=True)
    total=len(ctx.files); width=len(str(total))
    say(f'OGD Elsifyer SafeEngine {VERSION} ({BUILD})')
    say(f'Data: {ctx.data}')
    say(_(f'Plugin trovati: {total} | header illeggibili: {len(ctx.errors)}',f'Plugins found: {total} | unreadable headers: {len(ctx.errors)}'))
    say(_('Log R88: ','R88 log: ')+(_('presente, ','present, ')+str(len(ctx.r88))+_(' voci (',' entries (')+ctx.r88_info['modified']+')' if ctx.r88_info['present'] else _('assente','absent')))
    if ctx.registry:say(_(f'Registro OGD: {len(ctx.registry.entries)} voci ({ctx.registry.path})',f'OGD registry: {len(ctx.registry.entries)} entries ({ctx.registry.path})'))
    say('-'*72)
    rows=[]; t0=time.perf_counter()
    for i,k in enumerate(sorted(ctx.files),1):
        t=time.perf_counter(); a=ctx.audit(k); rows.append(asdict(a))
        if verbose:
            extra=[]
            if a.r88:extra.append('R88')
            if a.ogd_registry:extra.append('OGD')
            say(f'[{i:>{width}}/{total}] {a.status:<24} {a.name}  ({sum(a.records.values())} record, {time.perf_counter()-t:.2f}s)'+(f"  [{' '.join(extra)}]" if extra else ''))
        elif i%50==0 or i==total:say(f'[{i}/{total}] analizzati')
    target.mkdir(parents=True,exist_ok=True)
    summary=dict(Counter(x['status'] for x in rows))
    result={'version':VERSION,'build':BUILD,'data':str(ctx.data),'summary':summary,'header_errors':ctx.errors,'r88':ctx.r88_info,'registry':str(ctx.registry.path) if ctx.registry else None,'plugins':rows}
    (target/'audit.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
    with (target/'audit.csv').open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['Plugin','Status','Flags','OwnRecords','OutOfRange','Below800Informational','MaxID','R88','OGDRegistry','Reasons','Dependents','PresetRefs'])
        for a in rows:w.writerow([a['name'],a['status'],a['flags'],a['own_records'],a['own_out_of_range'],a['own_below_800'],a['highest_own_id'],a['r88'],a['ogd_registry'],'; '.join(a['reasons']),'; '.join(a['dependents']),'; '.join(a['preset_refs'])])
    say('-'*72)
    say(_(f'Completato in {time.perf_counter()-t0:.1f}s. Report: {target}',f'Completed in {time.perf_counter()-t0:.1f}s. Report: {target}'))
    risk=[r['name'] for r in rows if r['status']=='R88_RISK']
    if risk:
        say(_(f'ATTENZIONE: {len(risk)} plugin marcati ESL da R88 con fattori di rischio (dark face / preset):',f'WARNING: {len(risk)} plugins flagged ESL by R88 with risk factors (dark faces / presets):'))
        for n in risk:say(f'   - {n}')
    say(json.dumps(summary,indent=2))
    return result

# --------------------------------------------------------------------------- plain-language output

UNDO_HINT=_("Per annullare: pulsante ANNULLA UN'OPERAZIONE (o RIPRISTINA UN PLUGIN), oppure menu [8] Ripristino.","To undo: button UNDO AN OPERATION (or RESTORE A PLUGIN), or menu [8] Restore.")
STATUS_LEGEND=(
_("Cosa vogliono dire gli stati:\n"
"  BLOCK                   = non convertibile in ESL in sicurezza (il motivo è nel report CSV, colonna Reasons)\n"
"  CANDIDATE_OVERRIDE_ONLY = candidato sicuro: modifica solo oggetti esistenti, si può rendere ESL\n"
"  ALREADY_LIGHT           = già light (ESL): non viene toccato\n"
"  LIGHT_REVIEW            = già light ma con anomalie: da controllare a mano, non è per forza rotto\n"
"  R88_RISK                = R88 gli ha messo il flag ESL e ha fattori di rischio (dark face, preset): usa R88 Fixer","What the states mean:\n"
"  BLOCK                   = cannot be made ESL safely (the reason is in the CSV report, Reasons column)\n"
"  CANDIDATE_OVERRIDE_ONLY = safe candidate: only edits existing objects, can be made ESL\n"
"  ALREADY_LIGHT           = already light (ESL): not touched\n"
"  LIGHT_REVIEW            = already light but with anomalies: check by hand, not necessarily broken\n"
"  R88_RISK                = R88 set its ESL flag and it has risk factors (dark faces, presets): use R88 Fixer"))

def explain(title:str,what:str,why:str,writes:bool):
    if os.environ.get('OGD_GUI')=='1':return  # la GUI ha già spiegato tutto nel suo log
    print('='*72);print(title);print(_('Cosa fa : ','What    : ')+what);print(_('Perché  : ','Why     : ')+why)
    print(_('Modifica Data: ','Changes Data: ')+(_('SÌ, con backup di ogni file prima di toccarlo','YES, with a backup of every file before touching it') if writes else _('NO, solo lettura','NO, read only')))
    print('='*72,flush=True)

def say_backup(b:dict):
    print(_(f"BACKUP OK   {b['plugin']}  (flag {b['flags']}, {b['size']:,} byte)",f"BACKUP OK   {b['plugin']}  (flag {b['flags']}, {b['size']:,} bytes)").replace(',','.'))
    print(_(f"            salvato in: {b['backup']}",f"            saved in: {b['backup']}"))
    print(_(f"            impronta sha256: {b['sha256'][:16]}... (serve a verificare che il backup non si rovini)",f"            sha256 fingerprint: {b['sha256'][:16]}... (used to check the backup never gets damaged)"),flush=True)

def say_change(r:dict,verb:str):
    print(f"{verb}  {r['plugin']}: flag {r['old_flags']} -> {r['new_flags']}")
    if r.get('installed'):print(_('            il file in Data è stato aggiornato','            the file in Data was updated'))
    else:print(_('            Data NON è stata toccata: la copia nuova è in ','            Data was NOT touched: the new copy is in ')+r['output'])
    if r.get('backup'):print(_('            backup dell\'originale: ','            backup of the original: ')+str(r['backup']))
    print('            '+UNDO_HINT,flush=True)

def say_restore(r:dict):
    if not r.get('changed'):print(_(f"NESSUNA MODIFICA  {r['plugin']}: il file in Data era già identico al backup scelto.",f"NO CHANGE  {r['plugin']}: the file in Data was already identical to the chosen backup."));return
    print(_(f"RIPRISTINATO  {r['plugin']}: rimesso il backup {Path(r['restored_from']).name}",f"RESTORED  {r['plugin']}: put back backup {Path(r['restored_from']).name}"))
    if r.get('pre_restore_backup'):print(_('            lo stato di prima è stato salvato in: ','            the previous state was saved in: ')+r['pre_restore_backup']+_(' (così puoi tornare indietro anche da qui)',' (so you can go back from here too)'))
    print(flush=True)

# --------------------------------------------------------------------------- interactive menu

def menu(args) -> int:
    """Numbered menu: every choice is made with numbers, no plugin names to type."""
    def ask(q):
        try:return input(q).strip()
        except EOFError:return '0'
    def pick(items,label):
        """Show a numbered list and return the chosen item (None = cancel)."""
        if not items:print(_('Elenco vuoto.','Empty list.'));return None
        for i,x in enumerate(items,1):print(f'[{i}] {label(x)}')
        n=ask(_('Numero ([0] annulla): ','Number ([0] cancel): '))
        return items[int(n)-1] if n.isdigit() and 1<=int(n)<=len(items) else None
    def yes(q):return ask(q+_(' [1] Si  [0] No: ',' [1] Yes  [0] No: '))=='1'
    while True:
        print('\n' + '='*64)
        print(f' OGD Elsifyer SafeEngine {VERSION} ({BUILD})')
        print(f' Data: {args.data}')
        print('='*64)
        print(_(' [1] OGD ELSIFY - fa tutto da sola (consigliato se sei alle prime armi)',' [1] OGD ELSIFY - does everything by itself (recommended for beginners)'))
        print(_(' [2] R88 FIXER - sistema in blocco i plugin marcati da R88',' [2] R88 FIXER - fixes all plugins flagged by R88 at once'))
        print(_(' [3] Audit completo (solo lettura, riga per ogni plugin)',' [3] Full audit (read only, one line per plugin)'))
        print(_(' [4] Elenca plugin R88 a rischio (R88_RISK)',' [4] List R88 plugins at risk (R88_RISK)'))
        print(_(' [5] Togli flag ESL di R88 - avanzato (copie, uno alla volta...)',' [5] Remove R88 ESL flag - advanced (copies, one at a time...)'))
        print(_(' [6] Rendi ESL un candidato sicuro (copia o installazione)',' [6] Make a safe candidate ESL (copy or install)'))
        print(_(' [7] Backup di plugin',' [7] Back up plugins'))
        print(_(' [8] Ripristino (annulla OGD Elsify / R88 Fixer o un plugin)',' [8] Restore (undo OGD Elsify / R88 Fixer or one plugin)'))
        print(_(' [9] Elenco backup e registro OGD',' [9] Backup list and OGD registry'))
        print(_(' [0] Esci',' [0] Exit'))
        c={'1':'E','2':'2','3':'1','4':'3','5':'4','6':'5','7':'6','8':'7','9':'89','0':'0'}.get(ask(_('Scelta: ','Choice: ')),'?')
        if c=='0':return 0
        try:
            if c=='E':
                print();print(ELSIFY_HELP);print()
                if yes(_('Avvio OGD Elsify?','Start OGD Elsify?')):
                    ogd_elsify(args.data,Registry(args.registry),args.backups)
            elif c=='1':main_args(['audit'],args)
            elif c=='2':
                ctx=Context(args.data,Registry(args.registry));st=r88_status(ctx)
                print('\n--- R88 FIXER ---');print(textwrap.fill(R88_FIXER_NOTE,64));print()
                if not st['log_present']:print(_('Log di R88 non trovato in Data\\ESLify: R88 non risulta usato qui.','R88 log not found in Data\\ESLify: R88 does not seem to be used here.'));continue
                print(_(f"Plugin nel log di R88:             {st['listed']}",f"Plugins in the R88 log:            {st['listed']}"))
                print(_(f"  ancora con flag ESL da togliere:  {len(st['flagged'])}  (di cui a rischio: {len(st['risky'])})",f"  still with an ESL flag to remove: {len(st['flagged'])}  (at risk: {len(st['risky'])})"))
                print(_(f"  già sistemati (flag assente):     {len(st['already_fixed'])}",f"  already fixed (flag absent):      {len(st['already_fixed'])}"))
                print(_(f"  non più installati:               {len(st['not_installed'])}",f"  no longer installed:              {len(st['not_installed'])}"))
                if not st['flagged']:print(_('\nNiente da sistemare: tutto a posto.','\nNothing to fix: all good.'));continue
                which=ask(_(f"\n[1] Sistema TUTTI ({len(st['flagged'])})  [2] Solo quelli a rischio ({len(st['risky'])})  [0] annulla: ",f"\n[1] Fix ALL ({len(st['flagged'])})  [2] Only those at risk ({len(st['risky'])})  [0] cancel: "))
                if which=='2' and not st['risky']:print(_('Nessuno a rischio.','None at risk.'));continue
                if which in ('1','2') and yes(_('I file in Data vengono sostituiti, con backup di ognuno. Chiudi gioco/FO4Edit. Confermi?','Files in Data will be replaced, with a backup of each. Close game/FO4Edit. Confirm?')):
                    main_args(['r88-unflag','--all',*(['--risk-only'] if which=='2' else []),'--install','--confirm'],args)
                    print(_('Per annullare: voce [8] Ripristino, poi [1].','To undo: menu [8] Restore, then [1].'))
            elif c=='3':
                ctx=Context(args.data,Registry(args.registry))
                risk=[a for a in (ctx.audit(k) for k in r88_targets(ctx)) if a.status=='R88_RISK']
                if not risk:print(_('Nessun plugin R88 a rischio.','No R88 plugin at risk.'))
                for i,a in enumerate(risk,1):print(f'[{i}] {a.name}\n     {a.reasons[0]}')
            elif c=='4':
                ctx=Context(args.data,Registry(args.registry))
                every=r88_targets(ctx);risky=r88_targets(ctx,True)
                print(_(f'Plugin marcati ESL da R88: {len(every)}  (di cui a rischio: {len(risky)})',f'Plugins flagged ESL by R88: {len(every)}  (at risk: {len(risky)})'))
                if not every:continue
                which=ask(_(f'[1] TUTTI ({len(every)})  [2] Solo a rischio ({len(risky)})  [3] Scegli uno dall elenco  [0] annulla: ',f'[1] ALL ({len(every)})  [2] Only at risk ({len(risky)})  [3] Pick one from the list  [0] cancel: '))
                if which=='1':target=['--all']
                elif which=='2':
                    if not risky:print(_('Nessuno a rischio.','None at risk.'));continue
                    target=['--all','--risk-only']
                elif which=='3':
                    k=pick(every,lambda k:ctx.files[k].name)
                    if not k:continue
                    target=[ctx.files[k].name]
                else:continue
                inst=ask(_('[1] Solo copie fuori da Data  [2] Copie + installa in Data (backup di ognuno)  [0] annulla: ','[1] Copies outside Data only  [2] Copies + install into Data (backup of each)  [0] cancel: '))
                if inst in ('1','2') and yes(_('Confermi?','Confirm?')):
                    main_args(['r88-unflag',*target,'--confirm',*(['--install'] if inst=='2' else [])],args)
            elif c=='5':
                ctx=Context(args.data,Registry(args.registry))
                cand=[k for k in sorted(ctx.files) if ctx.audit(k).status=='CANDIDATE_OVERRIDE_ONLY']
                k=pick(cand,lambda k:ctx.files[k].name+(_('  (nel log di R88)','  (in the R88 log)') if k in ctx.r88 else ''))
                if not k:continue
                inst=ask(_('[1] Solo copia ESL fuori da Data  [2] Copia + installa in Data (con backup)  [0] annulla: ','[1] ESL copy outside Data only  [2] Copy + install into Data (with backup)  [0] cancel: '))
                if inst in ('1','2') and yes(_('Confermi?','Confirm?')):main_args(['make-copy',ctx.files[k].name,'--confirm',*(['--install'] if inst=='2' else [])],args)
            elif c=='6':
                ctx=Context(args.data,Registry(args.registry))
                every=r88_targets(ctx)
                which=ask(_(f'[1] Tutti i plugin marcati da R88 ({len(every)})  [2] Scegli uno dall elenco completo ({len(ctx.files)})  [0] annulla: ',f'[1] All plugins flagged by R88 ({len(every)})  [2] Pick one from the full list ({len(ctx.files)})  [0] cancel: '))
                if which=='1' and every:main_args(['backup',*[ctx.files[k].name for k in every]],args)
                elif which=='2':
                    k=pick(sorted(ctx.files),lambda k:ctx.files[k].name)
                    if k:main_args(['backup',ctx.files[k].name],args)
            elif c=='7':
                which=ask(_('[1] Annulla una rimozione in blocco (tutti i plugin insieme)  [2] Ripristina un plugin  [0] annulla: ','[1] Undo a batch run (all plugins together)  [2] Restore one plugin  [0] cancel: '))
                if which=='1':
                    rp=pick(find_unflag_reports(),lambda r:f"{r.parent.name}  ({len(json.loads(r.read_text(encoding='utf-8'))['done'])} plugin)")
                    if rp and yes(_('Tutti i plugin di quella passata tornano come prima (con backup dello stato attuale). Confermi?','All plugins of that run go back as before (with a backup of the current state). Confirm?')):
                        ctx=Context(args.data);clash=undo_conflicts(ctx,rp);force=[]
                        if clash:
                            print(_('\nQuesti plugin sono cambiati dopo quell operazione:','\nThese plugins changed after that operation:'))
                            for k,why in clash.items():print(f'  - {ctx.files[k].name if k in ctx.files else k}: {why}')
                            how=ask(_('[1] Lasciali come sono adesso (consigliato)  [2] Rimetti comunque la versione vecchia  [0] annulla: ','[1] Leave them as they are now (recommended)  [2] Put the old version back anyway  [0] cancel: '))
                            if how not in ('1','2'):continue
                            if how=='2':force=['--force']
                        main_args(['restore-batch',str(rp),'--confirm',*force],args)
                elif which=='2':
                    names=sorted({b['plugin'] for b in list_backups(args.backups)},key=str.lower)
                    name=pick(names,str)
                    if not name:continue
                    b=pick(list_backups(args.backups,name),lambda b:f"{b['id']}  flags {b['flags']}  {b.get('reason','')}")
                    if b and yes(_('Il file in Data verrà sostituito (prima ne faccio un backup). Confermi?','The file in Data will be replaced (a backup is made first). Confirm?')):
                        main_args(['restore',name,'--id',b['id'],'--confirm'],args)
            elif c=='89':main_args(['backups'],args);print();main_args(['registry'],args)
            else:print(_('Scelta non valida.','Invalid choice.'))
        except SystemExit:pass
        except (OSError,ValueError,RuntimeError) as e:print(_('ERRORE:','ERROR:'),friendly(e))

def main_args(extra:list[str],args) -> int:
    base=['--data',str(args.data),'--registry',str(args.registry),'--backups',str(args.backups)]
    return main(base+extra)

# --------------------------------------------------------------------------- CLI

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data',type=Path,default=DEFAULT_DATA)
    parser.add_argument('--lang',choices=['it','en'],default=LANG,help='lingua dei messaggi / message language')
    parser.add_argument('--registry',type=Path,default=DEFAULT_REGISTRY,help='persistent OGD registry (JSON, outside Data)')
    parser.add_argument('--backups',type=Path,default=DEFAULT_BACKUPS,help='backup folder (outside Data)')
    parser.add_argument('--version',action='version',version=f'{VERSION} ({BUILD})')
    sub=parser.add_subparsers(dest='action',required=True)
    audit=sub.add_parser('audit');audit.add_argument('--output',type=Path,default=None);audit.add_argument('--quiet',action='store_true',help='progress every 50 plugins only')
    copy=sub.add_parser('make-copy');copy.add_argument('plugin');copy.add_argument('--install',action='store_true',help='also replace the Data file (backup first)');copy.add_argument('--output',type=Path,default=None);copy.add_argument('--confirm',action='store_true',help='explicitly authorize creation of a staged copy')
    un=sub.add_parser('r88-unflag',help='clear the ESL flag set by R88 ESLify');un.add_argument('plugin',nargs='?');un.add_argument('--all',action='store_true',help='every R88-flagged .esp still carrying the ESL flag');un.add_argument('--risk-only',action='store_true',help='with --all: only R88_RISK plugins');un.add_argument('--output',type=Path,default=None);un.add_argument('--install',action='store_true',help='also replace the Data file (backup first)');un.add_argument('--confirm',action='store_true');un.add_argument('--ignore-limit',action='store_true',help='do not stop at the 254 normal plugin limit')
    bk=sub.add_parser('backup');bk.add_argument('plugin',nargs='+')
    rs=sub.add_parser('restore');rs.add_argument('plugin');rs.add_argument('--id',default=None,help='backup id (folder name); default = newest');rs.add_argument('--confirm',action='store_true')
    rb=sub.add_parser('restore-batch',help='undo a whole r88-unflag --all --install run');rb.add_argument('report',type=Path);rb.add_argument('--confirm',action='store_true');rb.add_argument('--force',action='store_true',help='also put back plugins changed or removed after that run')
    ls=sub.add_parser('backups');ls.add_argument('plugin',nargs='?');ls.add_argument('--json',action='store_true')
    sub.add_parser('status',help='JSON overview for the GUI (R88 state, candidates, undoable runs)')
    sub.add_parser('reports',help='JSON list of undoable batch runs')
    sub.add_parser('registry')
    el=sub.add_parser('elsify',help='one-click: audit + R88 Fixer + ESL for safe candidates, installed in Data');el.add_argument('--confirm',action='store_true')
    sub.add_parser('menu')
    args=parser.parse_args(argv)
    if args.action=='menu':return menu(args)
    stamp=datetime.now().strftime('%Y%m%d-%H%M%S')
    if args.action=='backups':
        found=list_backups(args.backups,args.plugin)
        if args.json:print(json.dumps(found,ensure_ascii=False));return 0
        if not found:print(_('Nessun backup.','No backups.'))
        for i,b in enumerate(found,1):print(f"[{i}] {b['id']}  {b['plugin']}  flags {b['flags']}  sha256 {b['sha256'][:12]}...  {b.get('reason','')}")
        return 0
    registry=Registry(args.registry)
    if args.action=='registry':
        if not registry.entries:print(_(f'Registro vuoto ({registry.path}).',f'Registry empty ({registry.path}).'))
        for i,e in enumerate(registry.entries,1):print(f"[{i}] {e['time']}  {e['action']:<18} {e.get('plugin','')}  {e.get('flags_before','')}->{e.get('flags_after','')}")
        return 0
    ctx=Context(args.data,registry)
    data=ctx.data
    for opt in ('registry','backups'):
        if not outside(getattr(args,opt),data):parser.error(_(f'--{opt} deve stare fuori da Data',f'--{opt} must be outside Data'))
    def plugin_key(name):
        if name.lower() not in ctx.files:parser.error(_(f'plugin non trovato in Data: {name}',f'plugin not found in Data: {name}'))
        return name.lower()
    if args.action=='reports':
        out=[]
        for rp in find_unflag_reports():
            info=json.loads(rp.read_text(encoding='utf-8'))
            out.append({'path':str(rp),'name':rp.parent.name,'time':info.get('time',''),'count':len(info.get('done',[])),'plugins':[d['plugin'] for d in info.get('done',[])]})
        print(json.dumps(out,ensure_ascii=False));return 0
    if args.action=='status':
        st=r88_status(ctx)
        st['plugins']=len(ctx.files);st['header_errors']=len(ctx.errors)
        st['candidates']=[ctx.files[k].name for k in sorted(ctx.files) if ctx.audit(k).status=='CANDIDATE_OVERRIDE_ONLY']
        st['undoable_runs']=len(find_unflag_reports());st['backups']=len(list_backups(args.backups))
        st['data']=str(ctx.data);st['version']=f'{VERSION} ({BUILD})';st['running']=running_blockers()
        print(json.dumps(st,ensure_ascii=False));return 0
    if args.action=='elsify':
        if not args.confirm:parser.error('elsify requires --confirm (it writes into Data)')
        explain('OGD ELSIFY',_('audit, backup, R88 Fixer e ESL dei plugin sicuri, tutto in automatico, con un unico riepilogo','audit, backup, R88 Fixer and ESL for safe plugins, all automatic, with a single summary'),
                _('sistemare in un colpo solo i plugin marcati da R88 e liberare posti rendendo ESL solo ciò che è sicuro','fix the R88-flagged plugins in one go and free slots by making ESL only what is safe'),True)
        rep=ogd_elsify(args.data,registry,args.backups);return 0 if not (rep['failed'] or rep['skipped_limit']) else 2
    if args.action=='audit':
        out=args.output or TOOL_DIR/f'Audit_{stamp}'
        explain('AUDIT',_('legge ogni plugin (header, master, record, FormID, R88, preset LooksMenu, FaceGen) e scrive un report CSV e JSON','reads every plugin (header, masters, records, FormIDs, R88, LooksMenu presets, FaceGen) and writes a CSV and JSON report'),
                _('sapere quali plugin si possono rendere ESL in sicurezza e quali R88 ha marcato con rischio','know which plugins can safely be made ESL and which R88 flagged with risk'),False)
        res=run_audit(ctx,out,verbose=not args.quiet);print(STATUS_LEGEND);print(_(f'Il report completo (apribile con Excel/LibreOffice) è: {Path(out).resolve()/"audit.csv"}',f'The full report (opens with Excel/LibreOffice) is: {Path(out).resolve()/"audit.csv"}'));return 0
    if args.action=='make-copy':
        if not args.confirm:parser.error('make-copy requires --confirm')
        explain(_('RENDI ESL UN CANDIDATO: ','MAKE A CANDIDATE ESL: ')+args.plugin,_('mette il flag ESL (0x200) nell header del plugin, senza toccare i FormID','sets the ESL flag (0x200) in the plugin header, without touching FormIDs'),
                _('il plugin modifica solo oggetti già esistenti, quindi può stare nello spazio light e liberare un posto','the plugin only edits existing objects, so it can live in the light space and free a slot'),args.install)
        say_change(make_copy(ctx,plugin_key(args.plugin),args.output or TOOL_DIR/f'Staged_{stamp}',registry,args.backups,args.install),_('ESL FATTO ','ESL DONE  '));return 0
    if args.action=='r88-unflag':
        if not args.confirm:parser.error('r88-unflag requires --confirm')
        if args.all==bool(args.plugin):parser.error('r88-unflag needs a plugin name OR --all')
        if args.risk_only and not args.all:parser.error('--risk-only works only with --all')
        if args.all:
            explain('R88 FIXER'+(_(' (solo plugin a rischio)',' (only plugins at risk)') if args.risk_only else ''),_('toglie il flag ESL che R88 ha messo, plugin per plugin (cambiano 4 byte dell header, i FormID restano uguali)','removes the ESL flag set by R88, plugin by plugin (4 header bytes change, FormIDs stay the same)'),
                    _('R88 non e aggiornato per Fallout 4 AE: su alcuni plugin il suo flag causa dark face o preset LooksMenu che non si caricano','R88 is not updated for Fallout 4 AE: on some plugins its flag causes dark faces or LooksMenu presets that do not load'),args.install)
            rep=r88_unflag_all(ctx,args.output or TOOL_DIR/f'R88_Unflagged_{stamp}',registry,args.backups,args.install,args.risk_only,ignore_limit=args.ignore_limit)
            return 0 if not (rep['failed'] or rep['skipped_limit']) else 2
        explain('R88 FIXER: '+args.plugin,_('toglie il flag ESL che R88 ha messo su questo plugin','removes the ESL flag R88 set on this plugin'),_('R88 non e aggiornato per Fallout 4 AE','R88 is not updated for Fallout 4 AE'),args.install)
        say_change(r88_unflag(ctx,plugin_key(args.plugin),args.output or TOOL_DIR/f'R88_Unflagged_{stamp}',registry,args.backups,args.install,ignore_limit=args.ignore_limit),_('FLAG TOLTO','FLAG OFF  '));return 0
    if args.action=='backup':
        explain(_(f'BACKUP di {len(args.plugin)} plugin',f'BACKUP of {len(args.plugin)} plugins'),_('copia ogni plugin nella cartella dei backup, con un controllo di integrità','copies each plugin into the backup folder, with an integrity check'),
                _('così potrai sempre rimettere il file com e adesso','so you can always put the file back as it is now'),False)
        for name in args.plugin:say_backup(make_backup(ctx,plugin_key(name),args.backups,registry,'manual'))
        print(_(f'Fatto: {len(args.plugin)} backup in {Path(args.backups).resolve()}',f'Done: {len(args.plugin)} backups in {Path(args.backups).resolve()}'));print(_('Per rimettere un file: pulsante RIPRISTINA UN PLUGIN (o menu [8] -> [2]).','To put a file back: button RESTORE A PLUGIN (or menu [8] -> [2]).'));return 0
    if args.action=='restore':
        if not args.confirm:parser.error('restore requires --confirm (it writes into Data)')
        explain(_('RIPRISTINO: ','RESTORE: ')+args.plugin,_('rimette in Data il file salvato nel backup scelto','puts the file saved in the chosen backup back into Data'),_('annulla una modifica fatta da OGD o da altri','undoes a change made by OGD or by others'),True)
        say_restore(restore(ctx,args.plugin,args.backups,registry,args.id));return 0
    if args.action=='restore-batch':
        if not args.confirm:parser.error('restore-batch requires --confirm (it writes into Data)')
        explain(_('ANNULLA UN\'OPERAZIONE: ','UNDO AN OPERATION: ')+Path(args.report).parent.name,_('rimette ogni plugin di quella operazione com era prima, dall ultima modifica alla prima','puts every plugin of that operation back as before, from the last change to the first'),
                _('torni allo stato precedente in un colpo solo','you go back to the previous state in one go'),True)
        res=restore_batch(ctx,args.report,args.backups,registry,force=args.force)
        print(_('Lo stato attuale di ogni file è stato salvato prima in un nuovo backup: anche questo annullamento si può annullare.','The current state of each file was saved first in a new backup: this undo can be undone too.'));return 0 if not (res['failed'] or res['skipped']) else 2
    return 1

if __name__=='__main__':
    for s in (sys.stdout,sys.stderr):
        try:s.reconfigure(errors='replace')
        except AttributeError:pass
    try:sys.exit(main())
    except (OSError,ValueError,RuntimeError) as e:print('ERROR:',e,file=sys.stderr);sys.exit(1)

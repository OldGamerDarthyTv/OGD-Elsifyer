import io,json,struct,tempfile,unittest
from unittest import mock
import ogd_elsifyer
ogd_elsifyer.LANG='en'  # i test controllano i testi tecnici in inglese; l'italiano ha un test suo
from pathlib import Path
from ogd_elsifyer import Context, make_copy, get_header, ESL, Registry, make_backup, restore, r88_unflag, run_audit, list_backups, r88_unflag_all, restore_batch, r88_targets, find_unflag_reports, main, r88_status, ogd_elsify

def sub(tag,data):return struct.pack('<4sH',tag,len(data))+data
def rec(tag,fid,data=b'',flags=0):return struct.pack('<4sIIIII',tag,len(data),flags,fid,0,131)+data
def group(data):return struct.pack('<4sIIIII',b'GRUP',24+len(data),0,0,0,0)+data
def plugin(p, records, masters=(), flags=0):
    h=sub(b'HEDR',struct.pack('<fII',1.0,1,0x800))
    for m in masters:h+=sub(b'MAST',m.encode()+b'\0')+sub(b'DATA',b'\0'*8)
    p.write_bytes(rec(b'TES4',0,h,flags)+group(records));return p

class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve();self.data=self.root/'Data';self.data.mkdir()
        plugin(self.data/'Fallout4.esm',rec(b'GMST',0x800),flags=1)
        # mai leggere il plugins.txt vero del PC durante i test
        q=mock.patch.object(ogd_elsifyer,'plugins_txt',return_value=self.root/'plugins.txt',create=True);q.start();self.addCleanup(q.stop)
    def tearDown(self):self.tmp.cleanup()
    def test_strict_override_and_copy(self):
        p=plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']); original=p.read_bytes();c=Context(self.data)
        self.assertEqual(c.audit('patch.esp').status,'CANDIDATE_OVERRIDE_ONLY');res=make_copy(c,'patch.esp',self.root/'staged');dst=Path(res['output']);self.assertEqual(original,p.read_bytes());self.assertEqual(get_header(dst).flags,ESL);self.assertEqual(original[:8]+original[12:],dst.read_bytes()[:8]+dst.read_bytes()[12:]);
        with self.assertRaises(FileExistsError): make_copy(c,'patch.esp',self.root/'staged')
    def test_own_record_refused(self):
        plugin(self.data/'New.esp',rec(b'GMST',0x01000800),['Fallout4.esm']);a=Context(self.data).audit('new.esp');self.assertEqual(a.status,'BLOCK');self.assertEqual(a.own_records,1)
    def test_race_and_hdpt_refused(self):
        plugin(self.data/'Race.esp',rec(b'RACE',0x800)+rec(b'HDPT',0x801),['Fallout4.esm']);self.assertIn('sensitive record types', ';'.join(Context(self.data).audit('race.esp').reasons))
    def test_invalid_light(self):
        plugin(self.data/'Invalid.esp',rec(b'GMST',0x01001000),['Fallout4.esm'],ESL);self.assertEqual(Context(self.data).audit('invalid.esp').status,'LIGHT_REVIEW')
    def test_existing_light_small_id_informational(self):
        plugin(self.data/'Native.esl',rec(b'GMST',0x01000010),['Fallout4.esm'],ESL);a=Context(self.data).audit('native.esl');self.assertEqual(a.status,'ALREADY_LIGHT');self.assertEqual(a.own_below_800,1)
    def test_external_reference_block(self):
        plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']);q=self.data/'F4SE/Plugins/F4EE/Presets';q.mkdir(parents=True);(q/'test.json').write_text('{"HeadParts":["Patch.esp|000800"]}');self.assertEqual(Context(self.data).audit('patch.esp').status,'BLOCK')
    def test_dependents_block(self):
        plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']);plugin(self.data/'Child.esp',rec(b'GMST',0x800),['Fallout4.esm','Patch.esp']);self.assertEqual(Context(self.data).audit('patch.esp').status,'BLOCK')
    def test_bad_group_block(self):
        p=plugin(self.data/'Bad.esp',rec(b'GMST',0x800),['Fallout4.esm']);p.write_bytes(p.read_bytes()[:-1]);self.assertEqual(Context(self.data).audit('bad.esp').status,'BLOCK')
    def test_never_write_in_data(self):
        plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']);c=Context(self.data)
        with self.assertRaises(RuntimeError):make_copy(c,'patch.esp',self.data/'Staged')
    # ---- WORK 2026-12-19: R88, backup/restore, registry, verbose
    def r88(self,*names):
        d=self.data/'ESLify';d.mkdir(exist_ok=True);(d/'ESLify_LOG.txt').write_text('\n'.join(names))
    def reg(self):return Registry(self.root/'reg.json')
    def test_r88_race_is_risk(self):
        plugin(self.data/'Animated Race - X.esp',rec(b'RACE',0x01000800)+rec(b'HDPT',0x01000801),['Fallout4.esm'],ESL);self.r88('Animated Race - X.esp')
        a=Context(self.data).audit('animated race - x.esp');self.assertEqual(a.status,'R88_RISK');self.assertIn('RACE',a.reasons[0])
    def test_r88_plain_stays_light(self):
        plugin(self.data/'Plain.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL);self.r88('Plain.esp')
        a=Context(self.data).audit('plain.esp');self.assertEqual(a.status,'ALREADY_LIGHT');self.assertEqual(a.r88,'flagged')
    def test_facegen_block_and_r88_risk(self):
        plugin(self.data/'Npc.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL);self.r88('Npc.esp');(self.data/'Meshes/Actors/Character/FaceGenData/FaceGeom/Npc.esp').mkdir(parents=True)
        a=Context(self.data).audit('npc.esp');self.assertEqual(a.status,'R88_RISK');self.assertIn('FaceGen',a.reasons[0])
    def test_r88_listed_but_reverted(self):
        plugin(self.data/'Rev.esp',rec(b'GMST',0x800),['Fallout4.esm']);self.r88('Rev.esp')
        self.assertIn('ESL flag absent',Context(self.data).audit('rev.esp').r88)
    def test_r88_unflag_copy_and_install_restore(self):
        p=plugin(self.data/'Animated Race - X.esp',rec(b'RACE',0x01000800),['Fallout4.esm'],ESL);self.r88('Animated Race - X.esp');esl=p.read_bytes();r=self.reg();bk=self.root/'bk'
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=[]):
            res=r88_unflag(Context(self.data,r),'animated race - x.esp',self.root/'out',r,bk,install=True)
            self.assertTrue(res['installed']);now=p.read_bytes();self.assertEqual(get_header(p).flags&ESL,0);self.assertEqual(esl[:8]+esl[12:],now[:8]+now[12:])
            self.assertEqual(Path(res['backup'],p.name).read_bytes(),esl)
            self.assertIn('result of r88-unflag-install',Context(self.data,r).audit('animated race - x.esp').ogd_registry)
            back=restore(Context(self.data,r),'Animated Race - X.esp',bk,r,Path(res['backup']).name);self.assertTrue(back['changed']);self.assertEqual(p.read_bytes(),esl)
            self.assertEqual(len(list_backups(bk,p.name)),2)  # original + pre-restore
        self.assertEqual([e['action'] for e in r.entries],['backup','r88-unflag-install','backup','restore']);self.assertTrue(json.loads((self.root/'reg.json').read_text())['entries'])
    def test_r88_unflag_refuses_unlisted(self):
        plugin(self.data/'Author.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL);r=self.reg()
        with self.assertRaises(RuntimeError):r88_unflag(Context(self.data,r),'author.esp',self.root/'out',r,self.root/'bk')
    def test_restore_refuses_damaged_backup_and_running_game(self):
        p=plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']);r=self.reg();bk=self.root/'bk';b=make_backup(Context(self.data,r),'patch.esp',bk,r,'t')
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=['fallout4.exe']):
            with self.assertRaises(RuntimeError):p.write_bytes(b'x'*40);restore(Context(self.data,r),'Patch.esp',bk,r)
        Path(b['backup'],'Patch.esp').write_bytes(b'damaged')
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=[]):
            with self.assertRaises(RuntimeError):restore(Context(self.data,r),'Patch.esp',bk,r)
    def test_backup_outside_data_only(self):
        plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']);r=self.reg()
        with self.assertRaises(RuntimeError):make_backup(Context(self.data,r),'patch.esp',self.data/'bk',r,'t')
    def test_make_copy_registers_and_backs_up(self):
        plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']);r=self.reg()
        res=make_copy(Context(self.data,r),'patch.esp',self.root/'staged',r,self.root/'bk');self.assertTrue(res['backup']);self.assertEqual([e['action'] for e in r.entries],['backup','make-copy'])
        self.assertIn('original before',Context(self.data,r).audit('patch.esp').ogd_registry)
    def test_verbose_one_line_per_plugin_and_precheck(self):
        for i in range(3):plugin(self.data/f'P{i}.esp',rec(b'GMST',0x800),['Fallout4.esm'])
        buf=io.StringIO();run_audit(Context(self.data),self.root/'rep',stream=buf);lines=[l for l in buf.getvalue().splitlines() if l.startswith('[')]
        self.assertEqual(len(lines),4)  # Fallout4.esm + 3
        with self.assertRaises(FileExistsError):run_audit(Context(self.data),self.root/'rep',stream=io.StringIO())
    def batch_setup(self):
        ps=[plugin(self.data/'Animated Race - A.esp',rec(b'RACE',0x01000800),['Fallout4.esm'],ESL),
            plugin(self.data/'Plain1.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL),
            plugin(self.data/'Plain2.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL)]
        plugin(self.data/'Author.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL)          # ESL but not in R88 log: untouched
        plugin(self.data/'Gone.esp',rec(b'GMST',0x800),['Fallout4.esm'])                  # in log, flag already removed
        self.r88('Animated Race - A.esp','Plain1.esp','Plain2.esp','Gone.esp','Missing.esp')
        return ps
    def test_targets(self):
        self.batch_setup();c=Context(self.data)
        self.assertEqual(r88_targets(c),['animated race - a.esp','plain1.esp','plain2.esp']);self.assertEqual(r88_targets(c,True),['animated race - a.esp'])
    def test_unflag_all_install_then_restore_batch(self):
        ps=self.batch_setup();orig=[p.read_bytes() for p in ps];author=(self.data/'Author.esp').read_bytes();r=self.reg();bk=self.root/'bk';out=self.root/'R88_Unflagged_x'
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=[]) as rb:
            rep=r88_unflag_all(Context(self.data,r),out,r,bk,install=True,stream=io.StringIO())
            self.assertEqual(rb.call_count,1)  # process check only once for the whole batch
            self.assertEqual((rep['total'],rep['ok'],rep['failed']),(3,3,[]))
            for p,o in zip(ps,orig):b=p.read_bytes();self.assertEqual(get_header(p).flags&ESL,0);self.assertEqual(o[:8]+o[12:],b[:8]+b[12:])
            self.assertEqual((self.data/'Author.esp').read_bytes(),author)
            self.assertEqual(r88_targets(Context(self.data)),[])
            self.assertEqual(find_unflag_reports(self.root),[out/'r88_unflag_report.json'])
            res=restore_batch(Context(self.data,r),out/'r88_unflag_report.json',bk,r,stream=io.StringIO())
            self.assertEqual((res['ok'],res['failed']),(3,[]))
            for p,o in zip(ps,orig):self.assertEqual(p.read_bytes(),o)
    def test_unflag_all_continues_after_error(self):
        ps=self.batch_setup();r=self.reg();out=self.root/'out';out.mkdir();(out/'Plain1.esp').write_bytes(b'x')  # collision on one plugin
        rep=r88_unflag_all(Context(self.data,r),out,r,self.root/'bk',stream=io.StringIO())
        self.assertEqual(rep['ok'],2);self.assertEqual([f['plugin'] for f in rep['failed']],['Plain1.esp'])
        for p in ps:self.assertTrue(get_header(p).flags&ESL)  # copies only: Data untouched
    def test_unflag_all_refuses_running_game(self):
        self.batch_setup();r=self.reg()
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=['fallout4.exe']):
            with self.assertRaises(RuntimeError):r88_unflag_all(Context(self.data,r),self.root/'out',r,self.root/'bk',install=True,stream=io.StringIO())
        self.assertEqual(r.entries,[])
    def test_cli_all_and_name_exclusive(self):
        self.batch_setup()
        with self.assertRaises(SystemExit):main(['--data',str(self.data),'--registry',str(self.root/'r.json'),'--backups',str(self.root/'b'),'r88-unflag','Plain1.esp','--all','--confirm'])
        with self.assertRaises(SystemExit):main(['--data',str(self.data),'--registry',str(self.root/'r.json'),'--backups',str(self.root/'b'),'r88-unflag','--risk-only','--confirm'])
    def test_r88_status(self):
        self.batch_setup();st=r88_status(Context(self.data))
        self.assertEqual((st['listed'],len(st['flagged']),st['risky'],st['already_fixed'],st['not_installed']),(5,3,['Animated Race - A.esp'],['Gone.esp'],['missing.esp']))
    def test_ogd_elsify_full_run_and_undo(self):
        ps=self.batch_setup();cand=plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm'])
        before={p.name:p.read_bytes() for p in self.data.iterdir() if p.is_file()};r=self.reg();bk=self.root/'bk'
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=[]):
            rep=ogd_elsify(self.data,r,bk,root=self.root,stream=io.StringIO())
            self.assertEqual(sorted(rep['r88_fixed']),['Animated Race - A.esp','Plain1.esp','Plain2.esp'])
            self.assertEqual(rep['esl_made'],['Patch.esp']);self.assertEqual(rep['failed'],[])  # R88-listed plugins never re-ESL'd
            self.assertEqual(rep['skipped_r88_listed'],['Gone.esp','Plain1.esp','Plain2.esp'])
            self.assertTrue(get_header(cand).flags&ESL)
            for p in ps:self.assertFalse(get_header(p).flags&ESL)
            self.assertTrue((Path(rep['folder'])/'audit_prima'/'audit.csv').exists())
            rp=find_unflag_reports(self.root)[0];self.assertEqual(rp.name,'ogd_elsify_report.json')
            restore_batch(Context(self.data,r),rp,bk,r,stream=io.StringIO())
        after={p.name:p.read_bytes() for p in self.data.iterdir() if p.is_file()}
        self.assertEqual(before,after)  # everything back exactly as before
    def test_ogd_elsify_refuses_running_game(self):
        self.batch_setup();r=self.reg();before={p.name:p.read_bytes() for p in self.data.iterdir() if p.is_file()}
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=['fallout4.exe']):
            with self.assertRaises(RuntimeError):ogd_elsify(self.data,r,self.root/'bk',root=self.root,stream=io.StringIO())
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.data.iterdir() if p.is_file()});self.assertEqual(r.entries,[])
    def test_restore_batch_file_touched_twice(self):
        p=plugin(self.data/'Twice.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL);self.r88('Twice.esp');orig=p.read_bytes();r=self.reg();bk=self.root/'bk'
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=[]):
            a=r88_unflag(Context(self.data,r),'twice.esp',self.root/'o1',r,bk,install=True)
            b=make_copy(Context(self.data,r),'twice.esp',self.root/'o2',r,bk,install=True)
            rp=self.root/'R88_Unflagged_t'/'r88_unflag_report.json';rp.parent.mkdir()
            rp.write_text(json.dumps({'install':True,'done':[a,b]}))
            restore_batch(Context(self.data,r),rp,bk,r,stream=io.StringIO())
        self.assertEqual(p.read_bytes(),orig)
    # ---- bug bash 1 regressions
    def test_bb1_backups_same_second_order(self):
        p=plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']);r=self.reg();bk=self.root/'bk';c=Context(self.data,r)
        ids=[make_backup(c,'patch.esp',bk,r,str(i))['backup'] for i in range(5)]
        self.assertEqual([b['folder'] for b in list_backups(bk,'Patch.esp')],ids)
    def test_bb1_r88_log_ansi(self):
        plugin(self.data/'Caffè.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL);d=self.data/'ESLify';d.mkdir();(d/'ESLify_LOG.txt').write_bytes('Caffè.esp\r\n'.encode('cp1252'))
        self.assertEqual(Context(self.data).audit('caffè.esp').r88,'flagged')
    def test_bb1_no_tmp_left_on_failed_replace(self):
        plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm']);c=Context(self.data)
        with mock.patch.object(ogd_elsifyer.os,'replace',side_effect=PermissionError('locked')):
            with self.assertRaises(PermissionError):ogd_elsifyer.replace_in_data(c,'Patch.esp',b'x'*30)
        self.assertFalse((self.data/'Patch.esp.ogdtmp').exists())
    def test_bb1_corrupt_registry_clear_error(self):
        (self.root/'reg.json').write_text('{broken')
        with self.assertRaises(RuntimeError) as e:self.reg()
        self.assertIn('damaged',str(e.exception))
    def test_bb1_make_copy_install_cli(self):
        p=plugin(self.data/'Patch.esp',rec(b'GMST',0x800),['Fallout4.esm'])
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=[]),mock.patch('sys.stdout',new=io.StringIO()):
            main(['--data',str(self.data),'--registry',str(self.root/'r.json'),'--backups',str(self.root/'b'),'make-copy','Patch.esp','--install','--confirm','--output',str(self.root/'st')])
        self.assertTrue(get_header(p).flags&ESL)
    # ---- bug bash 2 regressions
    def test_bb2_vortex_hardlink_kept_and_staging_fixed(self):
        import os
        p=plugin(self.data/'Linked.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL);self.r88('Linked.esp');stg=self.root/'staging';stg.mkdir();os.link(p,stg/'Linked.esp')
        orig=p.read_bytes();r=self.reg();bk=self.root/'bk'
        with mock.patch.object(ogd_elsifyer,'running_blockers',return_value=[]):
            res=r88_unflag(Context(self.data,r),'linked.esp',self.root/'o',r,bk,install=True)
            self.assertEqual(os.stat(p).st_nlink,2);self.assertFalse(get_header(stg/'Linked.esp').flags&ESL)
            restore(Context(self.data,r),'Linked.esp',bk,r,Path(res['backup']).name)
        self.assertEqual((stg/'Linked.esp').read_bytes(),orig);self.assertEqual(os.stat(p).st_nlink,2)
    def test_bb2_friendly_locked_message(self):
        self.assertIn('close Vortex',ogd_elsifyer.friendly(PermissionError(13,'Accesso negato')))
        ogd_elsifyer.LANG='it'
        try:self.assertIn('chiudi Vortex',ogd_elsifyer.friendly(PermissionError(13,'Accesso negato')))
        finally:ogd_elsifyer.LANG='en'
    # ---- 0.2.1: annullamento sicuro
    def elsified(self,*names):
        for n in names:plugin(self.data/n,rec(b'GMST',0x800),['Fallout4.esm'])
        r=self.reg();bk=self.root/'bk';rep=ogd_elsify(self.data,r,bk,root=self.root,stream=io.StringIO())
        return r,bk,Path(rep['folder'])/'ogd_elsify_report.json'
    def undo(self,r,bk,rp,**kw):
        buf=io.StringIO();return restore_batch(Context(self.data,r),rp,bk,r,stream=buf,**kw),buf.getvalue()
    def no_blockers(self):
        q=mock.patch.object(ogd_elsifyer,'running_blockers',return_value=[]);q.start();self.addCleanup(q.stop)
    def test_021_undo_keeps_updated_mod(self):
        self.no_blockers();r,bk,rp=self.elsified('Old.esp','Same.esp')
        old=plugin(self.data/'Old.esp',rec(b'GMST',0x800,b'VERSION2'),['Fallout4.esm']);v2=old.read_bytes()
        res,out=self.undo(r,bk,rp)
        self.assertEqual(old.read_bytes(),v2);self.assertEqual(res['skipped'],['Old.esp']);self.assertIn('SKIPPED',out)
        self.assertEqual(res['ok'],1);self.assertFalse(get_header(self.data/'Same.esp').flags&ESL)
    def test_021_undo_does_not_bring_back_removed_mod(self):
        self.no_blockers();r,bk,rp=self.elsified('Gone.esp');(self.data/'Gone.esp').unlink()
        res,_o=self.undo(r,bk,rp);self.assertEqual(res['skipped'],['Gone.esp']);self.assertFalse((self.data/'Gone.esp').exists())
    def test_021_undo_force(self):
        self.no_blockers();r,bk,rp=self.elsified('Old.esp');p=self.data/'Old.esp';before=json.loads(rp.read_text(encoding='utf-8'))['done'][0]['source_sha256']
        plugin(p,rec(b'GMST',0x800,b'VERSION2'),['Fallout4.esm']);v2=p.read_bytes()
        res,_o=self.undo(r,bk,rp,force=True);self.assertEqual(res['skipped'],[]);self.assertEqual(ogd_elsifyer.sha256(p),before)
        self.assertEqual((Path(list_backups(bk,'Old.esp')[-1]['folder'])/'Old.esp').read_bytes(),v2)  # la v2 resta nei backup
    def test_021_undo_twice_is_harmless(self):
        self.no_blockers();r,bk,rp=self.elsified('A.esp');self.undo(r,bk,rp);res,_o=self.undo(r,bk,rp);self.assertEqual((res['ok'],res['skipped'],res['failed']),(1,[],[]))
    def test_021_undo_warns_over_limit(self):
        self.no_blockers();r,bk,rp=self.elsified('A.esp','B.esp')
        with mock.patch.object(ogd_elsifyer,'NORMAL_LIMIT',2):_r,out=self.undo(r,bk,rp)
        self.assertIn('over the limit',out)
    def test_021_find_data_next_to_tool(self):
        self.assertEqual(ogd_elsifyer.find_data(self.root/'Tool'),self.data)
    def test_021_missing_data_clear_error(self):
        with self.assertRaises(RuntimeError) as e:Context(self.root/'nope')
        self.assertIn('--data',str(e.exception))
    # ---- 0.2.1: limite dei plugin normali
    def active(self,*names):(self.root/'plugins.txt').write_text('# comment\n'+'\n'.join(names),encoding='utf-8')
    def r88_many(self,n=5):
        names=[f'M{i}.esp' for i in range(n)]
        for x in names:plugin(self.data/x,rec(b'MISC',0x01000800),['Fallout4.esm'],ESL)
        plugin(self.data/'Z Race.esp',rec(b'RACE',0x01000800),['Fallout4.esm'],ESL);self.r88(*names,'Z Race.esp');return names
    def fix(self,limit,**kw):
        r=self.reg();buf=io.StringIO()
        with mock.patch.object(ogd_elsifyer,'NORMAL_LIMIT',limit):rep=r88_unflag_all(Context(self.data,r),self.root/'out',r,self.root/'bk',stream=buf,**kw)
        return rep,buf.getvalue()
    def test_021_slots_count_only_loaded(self):
        plugin(self.data/'On.esp',rec(b'GMST',0x800),['Fallout4.esm']);plugin(self.data/'Off.esp',rec(b'GMST',0x800),['Fallout4.esm'])
        plugin(self.data/'Light.esp',rec(b'GMST',0x800),['Fallout4.esm'],ESL);plugin(self.data/'ccX.esm',rec(b'GMST',0x800),['Fallout4.esm'],1)
        (self.root/'Fallout4.ccc').write_text('ccX.esm\n');self.active('*On.esp','Off.esp','*Light.esp','*NotInstalled.esp')
        self.assertEqual(ogd_elsifyer.normal_slots(Context(self.data)),(3,True))  # Fallout4.esm, ccX.esm, On.esp
    def test_021_slots_without_plugins_txt_worst_case(self):
        plugin(self.data/'A.esp',rec(b'GMST',0x800),['Fallout4.esm']);self.assertEqual(ogd_elsifyer.normal_slots(Context(self.data)),(2,False))
    def test_021_fixer_stops_at_limit_risky_first(self):
        self.no_blockers();names=self.r88_many();self.active(*['*'+n for n in names],'*Z Race.esp')
        rep,out=self.fix(3,install=True)  # Fallout4.esm = 1, posti liberi 2
        self.assertEqual(rep['ok'],2);self.assertEqual(len(rep['skipped_limit']),4)
        self.assertFalse(get_header(self.data/'Z Race.esp').flags&ESL)  # quelli a rischio passano per primi
        with mock.patch.object(ogd_elsifyer,'NORMAL_LIMIT',3):self.assertEqual(ogd_elsifyer.normal_slots(Context(self.data))[0],3)
        self.assertIn('limit',out);self.assertNotIn('nothing to do',out)
    def test_021_fixer_inactive_use_no_slot(self):
        self.no_blockers();self.r88_many();self.active('*Z Race.esp');rep,_o=self.fix(1,install=True)
        self.assertEqual((rep['ok'],rep['skipped_limit']),(5,['Z Race.esp']))
    def test_021_fixer_copies_not_limited(self):
        self.r88_many();rep,_o=self.fix(1);self.assertEqual((rep['ok'],rep['skipped_limit']),(6,[]))
    def test_021_fixer_ignore_limit(self):
        self.no_blockers();self.r88_many();rep,_o=self.fix(1,install=True,ignore_limit=True);self.assertEqual(rep['ok'],6)
    def test_021_single_unflag_respects_limit(self):
        self.no_blockers();self.r88_many(1);self.active('*M0.esp');r=self.reg();p=self.data/'M0.esp';b=p.read_bytes()
        with mock.patch.object(ogd_elsifyer,'NORMAL_LIMIT',1):
            with self.assertRaises(RuntimeError):r88_unflag(Context(self.data,r),'m0.esp',self.root/'o',r,self.root/'bk',install=True)
        self.assertEqual(p.read_bytes(),b);self.assertEqual(r.entries,[])
    def test_021_save_warning_only_for_new_records(self):
        self.no_blockers();self.r88_many(1);self.active('*M0.esp');_r,out=self.fix(254,install=True);self.assertIn('saves',out.lower());self.assertIn('M0.esp',out)
    def test_021_elsify_reports_limit(self):
        self.no_blockers();names=self.r88_many();self.active(*['*'+n for n in names]);buf=io.StringIO()
        with mock.patch.object(ogd_elsifyer,'NORMAL_LIMIT',3):rep=ogd_elsify(self.data,self.reg(),self.root/'bk',root=self.root,stream=buf)
        self.assertEqual(len(rep['skipped_limit']),3);self.assertIn('limit',buf.getvalue());self.assertIn('Active normal plugins: 3 of 3',buf.getvalue());self.assertIn('total loaded: 6',buf.getvalue())
class LanguageTests(unittest.TestCase):
    def test_italian_and_english_messages(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as d:
            data=Path(d)/'Data';data.mkdir()
            plugin(data/'Race.esp',rec(b'RACE',0x800),['Fallout4.esm'])
            try:
                ogd_elsifyer.LANG='it'
                it=';'.join(Context(data).audit('race.esp').reasons)
                ogd_elsifyer.LANG='en'
                en=';'.join(Context(data).audit('race.esp').reasons)
            finally:ogd_elsifyer.LANG='en'
            self.assertIn('tipi di record delicati',it);self.assertNotIn('sensitive',it)
            self.assertIn('sensitive record types',en)
    def test_review_status_same_in_both_languages(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as d:
            data=Path(d)/'Data';data.mkdir()
            plugin(data/'Bad.esl',rec(b'GMST',0x800)+rec(b'GMST',0x800),['Fallout4.esm'])
            out={}
            for lang in ('it','en'):
                ogd_elsifyer.LANG=lang;out[lang]=Context(data).audit('bad.esl').status
            ogd_elsifyer.LANG='en'
            self.assertEqual(out['it'],out['en'])

if __name__=='__main__':unittest.main(verbosity=2)

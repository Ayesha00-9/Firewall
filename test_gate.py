import asyncio
from contextlib import suppress
import socket
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from gate import Gate, Inspector, load, serve
from policy import Engine, Event, replay
from baseline import Baseline

class Policies(unittest.TestCase):
    def test_schedule_and_explanation(self):
        p=load('candidate.json')
        p['rules'][0]['hours']=[22,6]
        engine=Engine(p,['web'])
        for hour,allowed in [(21,False),(22,True),(0,True),(6,False)]:
            v=engine.decide(Event('127.0.0.1','web',3600*hour))
            self.assertEqual(v.allow,allowed)
            self.assertIn('operator-hours' if allowed else 'default deny',v.reason)
    def test_replay(self):
        e=Engine({'rules':[]},['web'])
        rows=list(replay(e,[dict(kind='decision',allow=True,event=dict(source='::1',service='web',ts=0))]))
        self.assertTrue(rows[0]['changed'])
    def test_adaptive(self):
        p=load('example.json')['policy']
        e=Engine(p,['web','other'])
        for n in range(3):
            e.decide(Event('127.0.0.1','other',n))
        self.assertIn('quarantine',e.decide(Event('127.0.0.1','web',3)).reason)
        self.assertTrue(e.decide(Event('127.0.0.1','web',122)).allow)
    def test_baseline(self):
        b=Baseline({'warmup':2})
        for t in (0,10,20):
            self.assertIsNone(b.observe(Event('::1','web',t)))
        self.assertIsNotNone(b.observe(Event('::1','web',21)))
        self.assertIsNone(b.observe(Event('::2','web',21)))
    def test_inspection(self):
        conn=SimpleNamespace(get_extra_info=lambda _:('::ffff:192.0.2.8',53204))
        self.assertEqual(Inspector().event(conn,'web').source,'192.0.2.8')
    def test_bad_config(self):
        cfg=load('example.json')
        cfg['listeners']['canary']['upstream']=['localhost',22]
        with self.assertRaises(ValueError):
            Gate(cfg)

class Wire(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.hits=0
        async def echo(r,w):
            self.hits+=1
            data=await r.read()
            w.write(data)
            await w.drain()
            w.close()
        self.backend=await asyncio.start_server(echo,'127.0.0.1',0)
        c=load('example.json')
        c['listeners']['web']['upstream'][1]=self.backend.sockets[0].getsockname()[1]
        self.logs=[]
        self.g=Gate(c,lambda kind,**kw:self.logs.append((kind,kw)))
        # Ephemeral listener ports avoid collisions in parallel tests.
        for s in self.g.listeners.values():
            s['bind'][1]=0
    async def asyncTearDown(self):
        await self.g.close()
        self.backend.close()
        await self.backend.wait_closed()
    async def connect(self,i):
        return await asyncio.open_connection(*self.g.servers[i].sockets[0].getsockname())
    async def test_relay_and_decoy(self):
        await self.g.start()
        for idx in (0,1):
            r,w=await self.connect(idx)
            w.write(b'hello')
            w.write_eof()
            self.assertEqual(await asyncio.wait_for(r.read(),2), b'hello' if idx==0 else b'')
            w.close()
            await w.wait_closed()
        self.assertEqual(self.hits,1)
        self.assertIn('fingerprint',[k for k,v in self.logs])
    async def test_timed_rollback(self):
        with patch('gate.load',return_value={'rules':[]}),patch('asyncio.unix_events._UnixSelectorEventLoop.add_signal_handler') if sys.platform=='linux' else suppress():
            task=asyncio.create_task(serve(SimpleNamespace(trial='test',seconds=.15),self.g))
            try:
                while not any(k=='ready' for k,v in self.logs):
                    await asyncio.sleep(.005)
                r,w=await self.connect(0)
                self.assertEqual(await asyncio.wait_for(r.read(),1),b'')
                w.close()
                self.assertEqual(self.hits,0)
                await asyncio.sleep(.2)
                r,w=await self.connect(0)
                w.write(b'restored')
                w.write_eof()
                self.assertEqual(await asyncio.wait_for(r.read(),1),b'restored')
                w.close()
            finally:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

    async def test_early_rollback(self):
        from gate import RollbackGuard
        self.g.guard = RollbackGuard(dict(service='web', cidr='127.0.0.1/32', threshold=2),
                                     self.g.listeners)
        with patch('gate.load',return_value={'rules':[]}), patch.object(
                asyncio.get_running_loop(), 'add_signal_handler'):
            task=asyncio.create_task(serve(SimpleNamespace(trial='test',seconds=60),self.g))
            try:
                async with asyncio.timeout(2):
                    while not any(k=='ready' for k,v in self.logs):
                        await asyncio.sleep(.005)
                    for _ in range(2):
                        r,w=await self.connect(0)
                        self.assertEqual(await r.read(),b'')
                        w.close()
                        await w.wait_closed()
                    self.assertEqual(self.hits,0)
                    rollback, = [v for k,v in self.logs if k=='rollback']
                    self.assertEqual(rollback['trigger'],'critical_policy_denials')
                    self.assertIn('local-web',rollback['base_reason'])
                    r,w=await self.connect(0)
                    w.write(b'restored')
                    w.write_eof()
                    self.assertEqual(await r.read(),b'restored')
                    w.close()
                    await w.wait_closed()
            finally:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task


class Packets(unittest.TestCase):
    def test_syn_and_malformed_frames(self):
        from packets import inspect_syn
        raw=bytearray(40)
        raw[0],raw[3],raw[9]=0x45,40,6
        raw[15],raw[19],raw[23],raw[32],raw[33]=1,2,80,0x50,2
        lookup={('0.0.0.2',80):'web'}
        self.assertEqual(inspect_syn(bytes(raw),lookup,0),Event('0.0.0.1','web',0))
        for cut in range(40):
            self.assertIsNone(inspect_syn(bytes(raw[:cut]),lookup,0))
        raw[6]=0x20
        self.assertIsNone(inspect_syn(bytes(raw),lookup,0))

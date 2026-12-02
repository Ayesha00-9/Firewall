"""Service firewall and bounded TCP relay."""
import argparse
import asyncio
from baseline import Baseline
import hashlib
import json
import signal
import sys
import time
from dataclasses import asdict
from ipaddress import ip_address, ip_network
from collections import deque
from pathlib import Path
from policy import Engine, Event, Verdict, fields, integer, replay

def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))

def audit(kind, **details):
    print(json.dumps(dict(kind=kind, **details), separators=(',',':')),flush=True)

def endpoint(pair, listener=False):
    host,port=pair
    if listener:
        ip_address(host)
    if not isinstance(host,str) or not host:
        raise ValueError("invalid host")
    return host,integer(port,1,65535)

class Inspector:
    def event(self,conn,service):
        addr=ip_address(conn.get_extra_info('peername')[0])
        return Event(str(getattr(addr,'ipv4_mapped',None) or addr),service,time.time())

async def relay(src,dst):
    while chunk:=await src.read(65536):
        dst.write(chunk)
        await dst.drain()
    if dst.can_write_eof():
        dst.write_eof()
        await dst.drain()

class RollbackGuard:
    """Count candidate-only denials on one critical service and source subnet."""
    def __init__(self, config, listeners):
        fields(config, ('service', 'cidr', 'threshold', 'window_seconds'))
        self.service = config['service']
        if self.service not in listeners or listeners[self.service].get('decoy'):
            raise ValueError("rollback guard requires a real service")
        self.network = ip_network(config['cidr'])
        self.threshold = integer(config.get('threshold', 3), 1, 1000)
        self.window = integer(config.get('window_seconds', 15), 1, 3600)
        self.denials = deque(maxlen=self.threshold)

    def observe(self, event, base, trial, now):
        if (event.service != self.service or ip_address(event.source) not in self.network
                or not base.allow or trial.allow):
            return False
        while self.denials and now - self.denials[0] >= self.window:
            self.denials.popleft()
        self.denials.append(now)
        return len(self.denials) >= self.threshold


class Gate:
    def __init__(self,c,logger=audit):
        fields(c,('listeners','policy','max_connections','session_seconds','baseline','rollback_guard'))
        self.listeners=c['listeners']
        if not isinstance(self.listeners,dict) or not self.listeners:
            raise ValueError("listeners required")
        for svc,s in self.listeners.items():
            fields(s,('bind','upstream','decoy'))
            endpoint(s['bind'],True)
            if type(s.get('decoy',False)) is not bool or s.get('decoy',False)==('upstream' in s):
                raise ValueError("choose upstream or decoy")
            if 'upstream' in s:
                endpoint(s['upstream'])
        self.limit=integer(c.get('max_connections',128),1,10000)
        self.lifetime=integer(c.get('session_seconds',300),1,86400)
        self.engine=Engine(c['policy'],self.listeners)
        self.guard = RollbackGuard(c['rollback_guard'], self.listeners) if 'rollback_guard' in c else None
        self.shadow = None
        self.rollback = None
        self.logger=logger
        self.inspect=Inspector()
        self.observers=[Baseline(c['baseline'])] if 'baseline' in c else []
        self.tasks=set()
        self.servers=[]
    def accept(self,svc,r,w):
        if len(self.tasks)>=self.limit:
            w.close()
            self.logger('overload',service=svc,allow=False,reason='connection limit')
            return
        task=asyncio.create_task(self.handle(svc,r,w))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
    async def handle(self,svc,r,w):
        upstream=None
        try:
            event=self.inspect.event(w,svc)
            s=self.listeners[svc]
            if s.get('decoy'):
                self.logger('decoy',source=event.source,service=svc,allow=False,reason='isolated decoy')
                async with asyncio.timeout(1):
                    sample=await r.read(256)
                    self.logger('fingerprint',source=event.source,service=svc,
                                prefix_sha256=hashlib.sha256(sample).hexdigest(),size=len(sample))
                return
            for observer in self.observers:
                finding=observer.observe(event)
                if finding:
                    self.logger('anomaly',event=asdict(event),**finding)
            v=self.engine.decide(event)
            self.logger('decision',event=asdict(event),**asdict(v))
            if self.shadow is not None:
                base = self.shadow.decide(event)
                if self.guard.observe(event, base, v, time.monotonic()):
                    self.rollback(trigger='critical_policy_denials', event=asdict(event),
                                  base_reason=base.reason, trial_reason=v.reason,
                                  threshold=self.guard.threshold, window_seconds=self.guard.window)
            if not v.allow:
                return
            async with asyncio.timeout(self.lifetime):
                async with asyncio.timeout(3):
                    remote,upstream=await asyncio.open_connection(*s['upstream'])
                async with asyncio.TaskGroup() as group:
                    group.create_task(relay(r,upstream))
                    group.create_task(relay(remote,w))
        except (OSError,TimeoutError,ExceptionGroup) as exc:
            self.logger('connection_error',service=svc,error=str(exc))
        finally:
            for stream in (w,upstream):
                if stream:
                    stream.close()
    async def start(self):
        try:
            for svc,s in self.listeners.items():
                server=await asyncio.start_server(lambda r,w,k=svc:self.accept(k,r,w),
                    *s['bind'],start_serving=False)
                self.servers.append(server)
            for server in self.servers:
                await server.start_serving()
        except BaseException:
            await self.close()
            raise
    async def close(self):
        for server in self.servers:
            server.close()
        await asyncio.gather(*(s.wait_closed() for s in self.servers))
        tasks=list(self.tasks)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)

async def serve(args,gate):
    if args.trial:
        candidate=Engine(load(args.trial),gate.listeners)
    await gate.start()
    timer=None
    stop=asyncio.Event()
    loop=asyncio.get_running_loop()
    try:
        if args.trial:
            previous=gate.engine
            gate.engine=candidate
            if gate.guard is not None:
                gate.shadow = previous
                gate.guard.denials.clear()

            def rollback(trigger='trial_expired', **details):
                timer.cancel()
                gate.engine = previous
                gate.shadow = None
                gate.rollback = None
                for task in list(gate.tasks):
                    if task is not asyncio.current_task():
                        task.cancel()
                gate.logger('rollback', trigger=trigger, reason='base policy restored', **details)

            gate.rollback = rollback
            timer=loop.call_later(args.seconds,rollback)
        for sig in (signal.SIGTERM,signal.SIGINT):
            try:
                loop.add_signal_handler(sig,stop.set)
            except NotImplementedError:
                pass
        gate.logger('ready',trial=bool(args.trial))
        await stop.wait()
    finally:
        if timer:
            timer.cancel()
        await gate.close()

def main():
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=['check','serve','replay'])
    p.add_argument('config')
    p.add_argument('--trial',help='candidate policy JSON')
    p.add_argument('--seconds',type=int,default=60)
    p.add_argument('--events',help='JSONL traffic journal for replay')
    a=p.parse_args()
    integer(a.seconds,1,3600)
    gate=Gate(load(a.config))
    if a.mode=='serve':
        asyncio.run(serve(a,gate))
    elif a.mode=='replay':
        if not a.events:
            p.error('replay requires --events')
        engine=Engine(load(a.trial),gate.listeners) if a.trial else gate.engine
        with open(a.events,encoding='utf-8') as f:
            for result in replay(engine,(json.loads(line) for line in f)):
                audit('simulation',**result)
    elif a.trial:
        Engine(load(a.trial),gate.listeners)
if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,TypeError,KeyError) as err:
        sys.exit(f"gate: {err}")
    except KeyboardInterrupt:
        pass

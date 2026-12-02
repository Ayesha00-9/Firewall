"""Metadata-only policy engine. All times are UTC Unix seconds."""
from dataclasses import dataclass, asdict
from ipaddress import ip_address, ip_network
import json
import math

@dataclass(frozen=True)
class Event:
    source: str
    service: str
    ts: float

@dataclass(frozen=True)
class Verdict:
    allow: bool
    reason: str

def fields(obj, keys):
    if not isinstance(obj, dict) or obj.keys() - set(keys):
        raise ValueError(f"unexpected configuration fields: {obj}")

def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"expected integer {low}..{high}")
    return value

class Schedule:
    def __init__(self, rules, services):
        self.rules = []
        names = set()
        if not isinstance(rules, list):
            raise ValueError("rules must be a list")
        for r in rules:
            fields(r, ('id','cidr','service','hours','action'))
            name, svc, action = r['id'], r['service'], r['action']
            if not isinstance(name,str) or not name or name in names or svc not in services or action not in ('allow','deny'):
                raise ValueError("invalid rule identity, service or action")
            names.add(name)
            start,end = r.get('hours',[0,24])
            integer(start,0,23)
            integer(end,1,24)
            if start == end:
                raise ValueError("empty time range")
            self.rules.append((name,svc,ip_network(r['cidr']),start,end,action))
    def decide(self,e):
        ip = ip_address(e.source)
        hour = int(e.ts // 3600) % 24
        for name,svc,net,start,end,action in self.rules:
            active = start <= hour < end if start < end else hour >= start or hour < end
            if svc == e.service and ip in net and active:
                return Verdict(action == 'allow',f"{action} by {name} ({net}, {start:02}-{end:02} UTC)")
        return Verdict(False,"default deny: no matching rule")

class Adaptive:
    """Fixed-window strike counter. Never evict an active quarantine."""
    def __init__(self,c):
        fields(c,('threshold','window','cooldown','capacity'))
        self.threshold=integer(c.get('threshold',3),1,1000)
        self.window=integer(c.get('window',60),1,86400)
        self.cooldown=integer(c.get('cooldown',120),1,86400)
        self.capacity=integer(c.get('capacity',4096),1,100000)
        self.hosts={}
    def apply(self,e,verdict):
        expires,count,blocked=self.hosts.get(e.source,(0,0,False))
        if expires > e.ts and blocked:
            return Verdict(False,"adaptive quarantine after repeated denials")
        if verdict.allow:
            return verdict
        if expires <= e.ts:
            count,expires=0,e.ts+self.window
        if e.source not in self.hosts and len(self.hosts)>=self.capacity:
            # Bounded cleanup work per event; skip learning when saturated.
            oldest=next(iter(self.hosts))
            if self.hosts[oldest][0] <= e.ts:
                del self.hosts[oldest]
            else:
                return verdict
        count+=1
        blocked=count>=self.threshold
        self.hosts[e.source]=(e.ts+self.cooldown if blocked else expires,count,blocked)
        return verdict

class Engine:
    def __init__(self,c,services):
        fields(c,('rules','adaptive'))
        self.base=Schedule(c['rules'],services)
        self.filters=[Adaptive(c['adaptive'])] if 'adaptive' in c else []
    def decide(self,event):
        result=self.base.decide(event)
        for feature in self.filters:
            result=feature.apply(event,result)
        return result

def replay(engine, records):
    for row in records:
        if row.get('kind')!='decision':
            continue
        event=Event(**row['event'])
        if not math.isfinite(event.ts):
            raise ValueError("invalid timestamp")
        verdict=engine.decide(event)
        yield dict(event=asdict(event),previous=row['allow'],candidate=asdict(verdict),
                   changed=row['allow']!=verdict.allow)

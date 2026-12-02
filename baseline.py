"""Bounded per-peer interarrival baseline. Alerts never grant access."""
from collections import OrderedDict
from policy import fields, integer

class Baseline:
    def __init__(self, config):
        fields(config, ('warmup','factor','capacity'))
        self.warmup=integer(config.get('warmup',8),2,1000)
        self.factor=integer(config.get('factor',5),2,100)
        self.capacity=integer(config.get('capacity',4096),1,100000)
        self.samples=OrderedDict()

    def observe(self,e):
        key=e.source,e.service
        prior=self.samples.pop(key,None)
        if prior is None:
            if len(self.samples)>=self.capacity:
                self.samples.popitem(last=False)
            self.samples[key]=(e.ts,0,0)
            return
        last,mean,count=prior
        gap=max(0,e.ts-last)
        unusual=count>=self.warmup and gap*self.factor<mean
        # Freeze mean during bursts to limit baseline poisoning.
        if not unusual:
            mean=gap if count==0 else 0.8*mean+0.2*gap
        self.samples[key]=(max(e.ts,last),mean,count+1)
        if unusual:
            return dict(reason='arrival faster than learned baseline',
                        interval_seconds=gap,baseline_seconds=round(mean,4))

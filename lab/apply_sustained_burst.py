"""Install sustained-burst alerts into the existing lab gateway."""
from pathlib import Path

OLD = '''            if samples >= 8 and gap * 5 < average:
                self.record(path, 0, "connection-burst", 3)
            elif source in self.requests:'''
NEW = '''            fast = samples >= 8 and gap * 5 < average
            streak = self.burst_streaks.pop(source, deque(maxlen=3))
            while streak and now - streak[0] > 1.2:
                streak.popleft()
            if fast:
                streak.append(now)
                if len(streak) == 3:
                    self.record(path, 0, "connection-burst", 3)
                self.burst_streaks[source] = streak
                if len(self.burst_streaks) > 4096:
                    self.burst_streaks.popitem(last=False)
            elif source in self.requests:'''

def upgrade(source):
    if NEW in source:
        return source
    anchor = "        self.baselines = OrderedDict()"
    if source.count(OLD) != 1 or source.count(anchor) != 1:
        raise ValueError("Gateway structure differs from the supported version.")
    return source.replace(OLD, NEW, 1).replace(
        anchor, anchor + "\n        self.burst_streaks = OrderedDict()", 1
    )

if __name__ == "__main__":
    path = Path(__file__).with_name("gateway.py")
    original = path.read_bytes()
    source = original.decode("utf-8-sig").replace("\r\n", "\n")
    updated = upgrade(source)
    if updated == source:
        print("Sustained-burst detector already installed.")
    else:
        compile(updated, str(path), "exec")
        with path.with_name("gateway.before-burst.py").open("xb") as backup:
            backup.write(original)
        staged = path.with_suffix(".py.tmp")
        staged.write_text(updated, encoding="utf-8")
        staged.replace(path)
        print("Sustained-burst detector installed. Backup: lab/gateway.before-burst.py")

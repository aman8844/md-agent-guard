import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from md_agent_guard import Guard, Rule, Denied

class GuardTests(unittest.TestCase):
    def setUp(self):
        self.g = Guard('2', {'send': lambda x:x, 'read':lambda x:x}, {'send':Rule(True,'2'), 'read':Rule(False,'2')})
    def test_default_deny(self):
        with self.assertRaises(Denied): self.g.request('unknown',{})
    def test_approval_and_replay(self):
        r=self.g.request('send',{'x':1},'1')
        with self.assertRaises(Denied): self.g.execute(r)
        self.g.approve(r)
        self.assertEqual(self.g.execute(r),1)
        with self.assertRaises(Denied): self.g.execute(r)
    def test_snapshot(self):
        p={'x':[1]}; r=self.g.request('send',p); p['x'].append(2)
        self.g.approve(r); self.assertEqual(self.g.execute(r),[1])
    def test_budget(self):
        a=self.g.request('read',{'x':1},'2'); b=self.g.request('read',{'x':2},'1')
        self.g.execute(a)
        with self.assertRaises(Denied): self.g.execute(b)
    def test_action_limit(self):
        with self.assertRaises(Denied): self.g.request('read',{},'3')
    def test_stop(self):
        r=self.g.request('read',{'x':1}); self.g.stop()
        with self.assertRaises(Denied): self.g.execute(r)
        with self.assertRaises(Denied): self.g.request('read',{})
    def test_reject(self):
        r=self.g.request('send',{}); self.g.reject(r)
        with self.assertRaises(Denied): self.g.approve(r)
    def test_expiry(self):
        with patch('md_agent_guard.time.monotonic',return_value=1): r=self.g.request('read',{},ttl=1)
        with patch('md_agent_guard.time.monotonic',return_value=2):
            with self.assertRaises(Denied): self.g.execute(r)
    def test_invalid_cost(self):
        for v in ['NaN','Infinity','-1']:
            with self.assertRaises(ValueError): self.g.request('read',{},v)
    def test_concurrent_replay(self):
        r=self.g.request('read',{'x':1},'1')
        def run(_):
            try: return self.g.execute(r)
            except Denied: return 0
        with ThreadPoolExecutor(8) as e: self.assertEqual(sum(e.map(run,range(20))),1)
        self.assertEqual(self.g.spent,1)
    def test_failure_charged(self):
        g=Guard(1,{'bad':lambda:1/0},{'bad':Rule(False,'1')}); r=g.request('bad',{},1)
        with self.assertRaises(ZeroDivisionError): g.execute(r)
        self.assertEqual(g.spent,1)
    def test_audit(self):
        r=self.g.request('read',{'x':'secret'}); self.g.execute(r); a=self.g.audit()
        self.assertEqual(a[1]['previous'],a[0]['hash']); self.assertNotIn('secret',str(a))
        a[0]['event']='changed'; self.assertEqual(self.g.audit()[0]['event'],'requested')
if __name__=='__main__': unittest.main()

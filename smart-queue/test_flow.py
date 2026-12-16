import os,tempfile,unittest,io,re
from urllib.parse import urlencode,urlsplit
with tempfile.TemporaryDirectory() as _unused: pass
TEMP=tempfile.TemporaryDirectory(); os.environ['CAMPUSFLOW_DB']=TEMP.name+'/test.sqlite3'
import app
class Client:
 def __init__(self): self.cookie=''
 def request(self,path,data=None):
  p=urlsplit(path); b=urlencode(data or {}).encode(); result={}
  def start(status,headers): result.update(status=int(status.split()[0]),headers=dict(headers))
  body=b''.join(app.application({'PATH_INFO':p.path,'QUERY_STRING':p.query,'REQUEST_METHOD':'POST' if data is not None else 'GET','CONTENT_LENGTH':str(len(b)),'wsgi.input':io.BytesIO(b),'HTTP_COOKIE':self.cookie,'REMOTE_ADDR':'test'},start)).decode(); h=result['headers'];
  if 'Set-Cookie' in h:self.cookie=h['Set-Cookie'].split(';')[0]
  m=re.search(r'name="csrf" value="([^"]+)"',body)
  if m:self.csrf=m[1]
  return result['status'],h,body
 def post(self,path,action,**kw): return self.request(path,dict(csrf=self.csrf,action=action,**kw))
class Flow(unittest.TestCase):
 def test_flow(self):
  a=Client(); a.request('/signup'); self.assertEqual(a.post('/signup','signup',slug='ies-test',name='IES test',location='Bhopal',username='admin',password='Test-password-123',confirm='Test-password-123',agree='on')[0],303); base='/i/ies-test'; self.assertEqual(a.request(base+'/admin')[0],200)
  self.assertEqual(a.post(base+'/admin','add_dept',name='Exam',prefix='EX',location='Block',duration=5,capacity=60)[0],303)
  self.assertEqual(a.post(base+'/admin','add_counter',dept=1,name='Counter 1')[0],303)
  self.assertEqual(a.post(base+'/admin','add_staff',username='operator',password='Test-password-123',role='operator',counter=1)[0],303)
  s=Client(); s.request(base+'/student'); r=s.post(base+'/student','join',dept=1,purpose='Verification',free=30,walk=5); self.assertEqual(r[0],303); track=r[1]['Location']; self.assertIn('EX-0001',s.request(track)[2]); self.assertEqual(s.post(base+'/student','join',dept=1,purpose='Verification',free=30,walk=5)[0],400)
  k=Client(); k.request(base+'/login'); self.assertEqual(k.post(base+'/login','login',username='operator',password='Test-password-123')[0],303); k.request(base+'/counter'); self.assertEqual(k.post(base+'/counter','operate',id=1,op='next')[0],303); self.assertIn('Your turn!',s.request(track)[2]); self.assertIn('EX-0001',s.request(base+'/display')[2]); self.assertEqual(k.post(base+'/counter','operate',id=1,op='complete')[0],303); self.assertIn('completed',s.request(track)[2]); self.assertEqual(k.request(base+'/admin')[0],403)
  a.request(base+'/admin'); self.assertEqual(a.post(base+'/admin','delete_dept',id=1)[0],400); self.assertEqual(a.post(base+'/admin','dept_state',id=1,state='archive')[0],303)
  b=Client(); b.request('/signup'); self.assertEqual(b.post('/signup','signup',slug='other-campus',name='Other',location='City',username='admin',password='Test-password-123',confirm='Test-password-123',agree='on')[0],303); b.request('/i/other-campus/admin'); self.assertEqual(b.post('/i/other-campus/admin','edit_dept',id=1,name='Hacked',location='X',duration=5,capacity=10)[0],404); self.assertNotIn('EX-0001',b.request('/i/other-campus/display')[2]); self.assertEqual(b.post('/i/other-campus/admin','add_dept',name='Unused',prefix='EX',location='X',duration=5,capacity=10)[0],303); self.assertEqual(b.post('/i/other-campus/admin','delete_dept',id=2)[0],303)
if __name__=='__main__':unittest.main()

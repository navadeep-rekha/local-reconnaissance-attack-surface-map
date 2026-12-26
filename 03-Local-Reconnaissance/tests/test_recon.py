import sys,unittest,threading,http.server,json,subprocess,tempfile
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import recon
def xml(ip='127.0.0.1',port='3000',state='open',exit='success'):
 return f'<nmaprun><host><address addr="{ip}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{port}"><state state="{state}"/><service name="http" product="test fixture"/></port></ports></host><runstats><finished exit="{exit}"/></runstats></nmaprun>'.encode()
class Test(unittest.TestCase):
 def test_parse_valid(self): self.assertEqual(recon.parse_scan(xml())[0]['port'],3000)
 def test_refuse_other_host(self):
  with self.assertRaises(ValueError): recon.parse_scan(xml(ip='192.0.2.1'))
 def test_refuse_other_port(self):
  with self.assertRaises(ValueError): recon.parse_scan(xml(port='80'))
 def test_closed(self):
  with self.assertRaises(ValueError): recon.parse_scan(xml(state='closed'))
 def test_scan_error(self):
  with self.assertRaises(ValueError): recon.parse_scan(xml(exit='error'))
 def test_external_link(self): self.assertIsNone(recon.local_path('https://example.org/test'))
 def test_protocol_relative(self): self.assertIsNone(recon.local_path('//example.org/test'))
 def test_remove_query(self): self.assertEqual(recon.local_path('/api?q=secret'),'/api')
 def test_cookie_redact(self):
  a=recon.cookie_metadata(['session=private123; Secure; HttpOnly; SameSite=Lax'])
  self.assertNotIn('private123',json.dumps(a));self.assertTrue(a[0]['http_only'])
 def test_page_metadata(self):
  p=recon.Page();p.feed('<form action="/login"><input name="user" value="secret"></form><script src="https://example.org/x"></script>')
  self.assertNotIn('secret',str(p.items));self.assertNotIn('example.org',str(p.items))
 def test_local_http_fixture(self):
  class Handler(http.server.BaseHTTPRequestHandler):
   def do_GET(self):
    self.send_response(200);self.send_header('Set-Cookie','session=secret-value; HttpOnly');self.send_header('Content-Type','text/html');self.end_headers();self.wfile.write(b'<a href="/sample?secret=1">Sample</a>')
   def log_message(self,*args): pass
  s=http.server.HTTPServer(('127.0.0.1',0),Handler);t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
  try:
   a=recon.response('/',s.server_port)
   self.assertEqual(a['status'],200);self.assertNotIn('secret-value',json.dumps(a));self.assertNotIn('secret=1',json.dumps(a));self.assertEqual(a['visible_markup'][0]['path'],'/sample')
  finally: s.shutdown();s.server_close();t.join()
 def test_failed_gate_prevents_scan(self):
  with tempfile.TemporaryDirectory() as d, patch.object(recon,'ROOT',Path(d)), patch.object(recon,'gate',return_value=(1,'simulated isolation failure')), patch.object(recon.subprocess,'run') as command, patch.object(sys,'argv',['recon.py','--authorized']):
   self.assertEqual(recon.main(),1); command.assert_not_called()
 def test_no_scope_confirmation(self):
  p=subprocess.run([sys.executable,str(Path(recon.__file__))],capture_output=True,text=True)
  self.assertEqual(p.returncode,2);self.assertIn('Sign Task 03 scope',p.stderr)
if __name__=='__main__': unittest.main()

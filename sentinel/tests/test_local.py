import unittest
from unittest.mock import patch, MagicMock
import time
from sentinel.scanner import local_target, normalize, public_addresses, fetch, ScanError
from fastapi.testclient import TestClient
from sentinel.app import app, TOKEN

class LocalTests(unittest.TestCase):
    def test_custom_port_preserved_and_scope_reset(self):
        for url in ('http://127.0.0.1:8766/', 'http://localhost:3000/', 'http://[::1]:8080/'):
            with local_target(url):
                self.assertEqual(normalize(url), url)
            with self.assertRaises(ScanError): normalize(url)

    def test_other_destinations_blocked(self):
        for url in ('http://10.0.0.1:8080', 'http://169.254.169.254/', 'http://example.com:8766', 'http://127.0.0.1:0'):
            with self.assertRaises(ScanError), local_target(url): pass
        with local_target('http://127.0.0.1:8766/'):
            for url in ('http://127.0.0.1:8765/', 'https://127.0.0.1:8766/', 'http://localhost:8766/', 'http://example.com/'):
                with self.assertRaises(ScanError): normalize(url)

    def test_dns_must_remain_loopback(self):
        with local_target('http://localhost:8766/'):
            for ips in (['127.0.0.1'], ['127.0.0.1','10.0.0.1']):
                with patch('sentinel.scanner.socket.getaddrinfo',return_value=[(2,1,6,'',(ip,8766)) for ip in ips]):
                    if len(ips)==1: self.assertEqual(public_addresses('localhost',8766),ips)
                    else:
                        with self.assertRaises(ScanError): public_addresses('localhost',8766)

    def test_fetch_uses_custom_port_and_host(self):
        conn=MagicMock(); response=conn.getresponse.return_value
        response.getheader.return_value=''; response.getheaders.return_value=[]
        response.status=200
        with local_target('http://127.0.0.1:8766/'), patch('sentinel.scanner.public_addresses',return_value=['127.0.0.1']), patch('sentinel.scanner.socket.create_connection') as connect, patch('sentinel.scanner.http.client.HTTPConnection',return_value=conn):
            fetch('http://127.0.0.1:8766/',time.monotonic()+5)
            self.assertEqual(connect.call_args.args[0],('127.0.0.1',8766))
            self.assertEqual(conn.request.call_args.kwargs['headers']['Host'],'127.0.0.1:8766')

    def test_local_intelligence_rejected_before_worker(self):
        with TestClient(app) as client, patch('sentinel.app.run_scan') as worker:
            response=client.post('/api/scan',headers={'x-sentinel-token':TOKEN},json={'url':'http://127.0.0.1:8766/','authorized':True,'local_testing':True,'check_reputation':True})
            self.assertEqual(response.status_code,400)
            worker.assert_not_called()

"""Comprueba lo que se inspecciona con F12: el tráfico con el servidor y las pruebas del panel."""
import http.cookiejar
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from http.server import HTTPServer

from cliente.infrastructure.http_gateway import HttpGateway
from securechat.domain.errors import ReusedNonceCounter
from securechat.infrastructure import crypto
from servidor.admin import ADMIN_SCRIPT, make_admin_handler

ROOT = pathlib.Path(__file__).resolve().parents[1]


class GatewayTrafficTest(unittest.TestCase):
    def test_records_exact_message_traffic_without_credentials_or_empty_polls(self):
        with tempfile.TemporaryDirectory() as directory:
            with socket.socket() as probe:
                probe.bind(('127.0.0.1', 0)); port = probe.getsockname()[1]
            process = subprocess.Popen([sys.executable, '-m', 'servidor.server', '--port', str(port),
                '--database', os.path.join(directory, 'server.sqlite3')], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                self.assertIn(b'Local server running', process.stdout.readline())
                alice, bob = HttpGateway(port, traffic=deque(maxlen=20)), HttpGateway(port, traffic=deque(maxlen=20))
                for gateway, name in ((alice, 'alice'), (bob, 'bobby')):
                    gateway.register(name, 'clave de prueba 1234', crypto.Identity.generate(name).bundle())
                    gateway.login(name, 'clave de prueba 1234')
                    gateway.heartbeat(); gateway.contacts(); gateway.pending_counts()
                self.assertEqual(bob.inbox(), [])
                envelope = {'message': {'sender': 'alice', 'recipient': 'bobby', 'ciphertext': 'Q0lGUkFETw', 'counter': 0}}
                message_id = alice.send('bobby', envelope)['id']
                delivered = bob.inbox()
                delivered[0]['envelope']['message']['ciphertext'] = 'cambiado en memoria'
                bob.acknowledge(message_id)
                alice.reserve_send_counter('bobby', 'ab' * 16, 0)
                with self.assertRaises(ReusedNonceCounter):
                    alice.reserve_send_counter('bobby', 'ab' * 16, 0)
            finally:
                process.terminate(); process.wait(timeout=5)
                process.stdout.close(); process.stderr.close()
        sent, received = list(alice.traffic), list(bob.traffic)
        self.assertEqual([entry['request'] for entry in sent], ['POST /send', 'POST /reserve-send-counter', 'POST /reserve-send-counter'])
        self.assertEqual(sent[0]['body'], {'recipient': 'bobby', 'envelope': envelope})
        self.assertEqual(sent[0]['response'], {'id': message_id})
        self.assertEqual([entry['status'] for entry in sent], [200, 200, 409])
        self.assertNotIn('response', sent[-1])
        self.assertEqual([entry['request'] for entry in received], ['GET /inbox', 'POST /ack'])
        self.assertEqual(received[0]['response'], [{'id': message_id, 'envelope': envelope}])
        self.assertNotIn('body', received[0])
        self.assertEqual(received[1]['body'], {'id': message_id})
        logged = json.dumps(sent + received)
        self.assertNotIn('clave de prueba', logged)
        self.assertNotIn('Bearer', logged)
        self.assertNotIn('token', logged)

    def test_gateway_without_traffic_log_keeps_working(self):
        self.assertIsNone(HttpGateway(8765).traffic)


class AdminLabJsonTest(unittest.TestCase):
    def test_security_labs_answer_json_only_to_the_logged_operator(self):
        with tempfile.TemporaryDirectory() as directory:
            server = HTTPServer(('127.0.0.1', 0), make_admin_handler(os.path.join(directory, 'db.sqlite'), 'clave-admin-segura'))
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            try:
                base = f'http://127.0.0.1:{server.server_port}'
                client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
                csrf = re.search(r'name="csrf" value="([^"]+)"', client.open(base + '/').read().decode()).group(1)
                def post(path, origin=base, **fields):
                    fields.setdefault('csrf', csrf)
                    data = urllib.parse.urlencode(fields).encode()
                    return client.open(urllib.request.Request(base + path, data=data, headers={'Origin': origin, 'Accept': 'application/json'}))
                def refused(code, path, **fields):
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        post(path, **fields)
                    self.assertEqual(error.exception.code, code)
                    body = json.loads(error.exception.read())
                    error.exception.close()
                    return body
                self.assertIn('error', refused(403, '/lab', action='lab_tamper', demo_text='Hola'))
                panel = post('/', action='login', password='clave-admin-segura').read().decode()
                self.assertEqual(panel.count('data-lab="'), 3)
                for scenario, title in (('prekey', 'Sustituir preclave'), ('tamper', 'Modificar mensaje'), ('replay', 'Repetir mensaje')):
                    with self.subTest(scenario=scenario):
                        response = post('/lab', action='lab_' + scenario, demo_text='Mensaje de prueba')
                        self.assertEqual(response.headers['Content-Type'], 'application/json; charset=utf-8')
                        self.assertEqual(response.headers['Cache-Control'], 'no-store')
                        result = json.loads(response.read())
                        self.assertEqual(result['scenario'], scenario)
                        self.assertEqual(result['title'], title)
                        self.assertIs(result['rejected'], True)
                        self.assertNotEqual(result['before'], result['after'])
                        self.assertEqual(len(result['steps']), 3)
                        self.assertTrue(result['explanation'])
                refused(403, '/lab', origin='http://otro.example', action='lab_tamper', demo_text='Hola')
                refused(403, '/lab', csrf='otra', action='lab_tamper', demo_text='Hola')
                refused(400, '/lab', action='lab_other', demo_text='Hola')
                refused(400, '/lab', action='lab_tamper', demo_text='   ')
            finally:
                server.shutdown(); thread.join(); server.server_close()

    def test_admin_script_sends_labs_as_a_named_fetch_request(self):
        self.assertIn("fetch('/lab'", ADMIN_SCRIPT)
        self.assertIn('data-lab', ADMIN_SCRIPT)
        self.assertNotIn('innerHTML', ADMIN_SCRIPT)


if __name__ == '__main__':
    unittest.main()

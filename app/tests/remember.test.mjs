import assert from 'node:assert/strict';
import test from 'node:test';
import { reliableIdentity, rememberedRule } from '../src/lib/remember.ts';

const info = {
  app: { name: 'browser.exe', path: 'C:\\apps\\browser.exe' },
  direction: 'outbound', protocol: 'tcp', remote_host: 'example.test',
  remote_ip: '192.0.2.1', remote_port: 443,
};

test('只允许明确身份生成程序规则', () => {
  for (const path of ['', '  ', 'x.exe', '\\x', 'C:\\*', 'C:\\..\\x', 'C:\\x ', 'C:\\x\ufffd', '\\\\server\\share']) {
    assert.equal(reliableIdentity(path), false, path);
    assert.equal(rememberedRule({ ...info, app: { path } }, true, 'forever', 'app', 100), null);
  }
  for (const path of ['System', 'C:\\apps\\x.exe', '\\device\\volume1\\x', '\\\\server\\share\\x']) {
    assert.equal(reliableIdentity(path), true, path);
  }
  assert.equal(rememberedRule(info, true, 'once', 'app', 100), null);
});

test('单独重试保存保留作用范围、动作和原回答时间', () => {
  const r = rememberedRule(info, false, 'minutes15', 'destination', 100);
  assert.equal(r.action, 'block');
  assert.equal(r.from_prompt, true);
  assert.equal(r.app_path, info.app.path);
  assert.equal(r.remote_host, info.remote_host);
  assert.equal(r.remote_ip, null);
  assert.equal(r.remote_ports, '443');
  assert.equal(r.protocol, 'tcp');
  assert.equal(r.expires_at, 900100);
  const host = rememberedRule({ ...info, remote_host: null }, true, 'hour1', 'host', 100);
  assert.equal(host.remote_ip, info.remote_ip);
  assert.equal(host.remote_ports, null);
  assert.equal(host.protocol, null);
  assert.equal(host.expires_at, 3600100);
  const session = rememberedRule(info, true, 'session', 'app', 100);
  assert.equal(session.session_only, true);
  assert.equal(session.action, 'allow');
  assert.equal(session.remote_host, null);
  assert.equal(session.remote_ip, null);
  assert.equal(session.direction, 'outbound');
});

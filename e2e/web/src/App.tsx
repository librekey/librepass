import { useCallback, useState } from 'react';
import { flows, getSession } from './rp';
import type { EnrollKind, Outcome } from './rp';

type Action = { label: string; run: () => Promise<Outcome>; needs?: 'session' | 'noSession' };

function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

export default function App() {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('admin123');
  const [factorName, setFactorName] = useState('LibrePass 模拟器');
  const [log, setLog] = useState<string[]>([]);
  const [session, setSession] = useState(getSession());
  const [last, setLast] = useState<Outcome | null>(null);

  // The test hook lives for the whole page lifetime.
  window.__rp ??= { last: null, seq: 0, busy: false, session: null, origin: location.origin };
  const hook = window.__rp;

  const perform = useCallback(
    async (run: () => Promise<Outcome>) => {
      if (hook.busy) return;
      hook.busy = true;
      let outcome: Outcome;
      try {
        outcome = await run();
      } catch (e) {
        outcome = { op: 'unexpected', ok: false, summary: { error: String(e) }, detail: String(e) };
      }
      hook.last = outcome;
      hook.seq += 1;
      hook.busy = false;
      hook.session = getSession();
      setLast(outcome);
      setSession(hook.session);
      setLog((lines) => [`== ${outcome.op} · ${outcome.ok ? 'OK' : 'FAILED'} ==\n${pretty(outcome.detail)}`, ...lines].slice(0, 30));
    },
    [hook],
  );

  const actions: Record<string, Action> = {
    'password-login': { label: '密码登录（绑定了 Passkey 时进入二步验证）', run: () => flows.passwordLogin(username, password) },
    logout: { label: '登出', run: () => flows.logout() },
    'enroll-passkey': {
      label: '绑定 Passkey',
      needs: 'session',
      run: () => flows.enroll('passkey' satisfies EnrollKind, factorName),
    },
    'enroll-security-key': {
      label: '绑定安全密钥',
      needs: 'session',
      run: () => flows.enroll('security_key' satisfies EnrollKind, factorName),
    },
    'enroll-discoverable': {
      label: '绑定免用户名 Passkey（可发现凭据）',
      needs: 'session',
      run: () => flows.enroll('discoverable' satisfies EnrollKind, factorName),
    },
    'list-factors': { label: '查看已绑定因素', needs: 'session', run: () => flows.listFactors() },
    unenroll: { label: '解绑第一个 Passkey / 安全密钥', needs: 'session', run: () => flows.unenrollFirst() },
    'passkey-login': {
      label: 'Passkey 登录（只需用户名）',
      needs: 'noSession',
      run: () => flows.passkeyLogin(username),
    },
    'discoverable-login': { label: '免用户名 Passkey 登录', needs: 'noSession', run: () => flows.discoverableLogin() },
    me: { label: '当前会话', needs: 'session', run: () => flows.me() },
  };

  const render = (name: string) => {
    const action = actions[name];
    const disabled = hook.busy || (action.needs === 'session' && !session) || (action.needs === 'noSession' && Boolean(session));
    return (
      <button
        key={name}
        type="button"
        data-action={name}
        disabled={disabled}
        onClick={() => void perform(action.run)}
      >
        {action.label}
      </button>
    );
  };

  return (
    <main>
      <h1>Passkey 测试站点</h1>
      <p className="hint">
        依赖方：<code>{location.origin}</code>（anycms-user）。预置账号 <code>admin / admin123</code>。 认证器：LibrePass
        虚拟设备（USB 安全密钥）。
      </p>

      <section>
        <h2>账号</h2>
        <label>
          用户名 <input data-testid="username" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>
          密码 <input data-testid="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <div className="row">{render('password-login')}</div>
        <p data-testid="session" className={session ? 'signed-in' : 'signed-out'}>
          会话：{session ? `${session.username}（已登录）` : '未登录'}
        </p>
      </section>

      <section>
        <h2>绑定</h2>
        <label>
          名称 <input data-testid="factor-name" value={factorName} onChange={(e) => setFactorName(e.target.value)} />
        </label>
        <div className="row">
          {render('enroll-passkey')}
          {render('enroll-security-key')}
          {render('enroll-discoverable')}
        </div>
        <div className="row">
          {render('list-factors')}
          {render('unenroll')}
          {render('logout')}
          {render('me')}
        </div>
      </section>

      <section>
        <h2>Passkey 登录</h2>
        <div className="row">
          {render('passkey-login')}
          {render('discoverable-login')}
        </div>
      </section>

      <section>
        <h2>结果</h2>
        <pre data-testid="out">{last ? `${last.op} → ${last.ok ? 'OK' : 'FAILED'}\n${JSON.stringify(last.summary, null, 2)}` : '尚未操作'}</pre>
      </section>

      <section>
        <h2>日志</h2>
        <pre>{log.join('\n\n')}</pre>
      </section>
    </main>
  );
}

// Username + password login against this server's /api endpoints.
// The session lives in an HttpOnly cookie, so JavaScript never sees the token.
(function () {
  const $ = (id) => document.getElementById(id);

  async function api(path, fields) {
    const init = { credentials: 'same-origin', signal: AbortSignal.timeout?.(30000) };
    if (fields) {
      init.method = 'POST';
      init.body = new URLSearchParams(fields);
    }
    try {
      const res = await fetch(path, init);
      let data = {};
      try { data = await res.json(); } catch (_) { /* non-JSON error page */ }
      return { ok: res.ok, status: res.status, data };
    } catch (_) {
      return { ok: false, status: 0, data: { error: 'Нет связи с сервером' } };
    }
  }

  function showApp(loggedIn) {
    $('auth-view').classList.toggle('hidden', loggedIn);
    $('app-view').classList.toggle('hidden', !loggedIn);
    $('logout-btn').classList.toggle('hidden', !loggedIn);
    if (loggedIn) document.dispatchEvent(new Event('session-ready'));
  }

  function setBusy(busy) {
    document.querySelectorAll('#auth-form button').forEach((b) => (b.disabled = busy));
  }

  async function submit(kind) {
    if ($('login-btn').disabled) return;
    const username = $('auth-username').value.trim();
    const password = $('auth-password').value;
    $('auth-msg').textContent = '';
    if (!username || !password) {
      $('auth-msg').textContent = 'Введите имя пользователя и пароль';
      return;
    }
    setBusy(true);
    const r = await api('/api/' + kind, { username, password });
    setBusy(false);
    if (r.ok) {
      $('auth-password').value = '';
      showApp(true);
      $('sj-address').focus();
    } else {
      $('auth-msg').textContent = r.data.error || 'Ошибка ' + r.status;
    }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    $('auth-form').addEventListener('submit', (e) => {
      e.preventDefault();
      submit('login');
    });
    $('register-btn').addEventListener('click', () => submit('register'));
    $('logout-btn').addEventListener('click', async () => {
      $('logout-btn').disabled = true;
      const result = await api('/api/logout', {});
      if (result.ok) location.reload();
      else {
        $('logout-btn').disabled = false;
        $('sj-error').textContent = 'Не удалось выйти. Попробуйте ещё раз.';
      }
    });

    const me = await api('/api/me');
    showApp(me.ok);
    if (!me.ok && me.status !== 401) {
      $('auth-msg').textContent = 'Не удалось проверить вход. Обновите страницу.';
    }
  });
})();

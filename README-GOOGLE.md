# Подключение входа через Google

1. Открой Google Cloud Console: https://console.cloud.google.com/apis/credentials
2. Создай OAuth client ID типа «Web application».
3. В Authorized JavaScript origins добавь `http://127.0.0.1:8000`.
4. Скопируй Client ID в `google-config.js` вместо `PASTE_GOOGLE_CLIENT_ID_HERE`.
5. Перезапусти приложение через `Запустить Кадр.bat`.

Кнопка «Продолжить с Google» использует официальный Google Identity Services. Приложение хранит локально только идентификатор Google и имя профиля, но не сохраняет пароль и токен. Для публикации единой учётной записи в интернете понадобится серверная часть.

## 1. Установка зависимостей

```bash
pip install -r requirements.txt
```

## 2. Запуск

| Назначение | Команда |
|------------|---------|
| Создать пользователя для входа | `python main.py user имя_пользователя` |
| Разобрать логи и сохранить в БД | `python main.py parser` |
| Веб-интерфейс | `python main.py start` |
| Просмотр данных в консоли | `python main.py logs` |
| Просмотр с фильтрами | `python main.py logs --start 2024-10-10 --stop 2024-10-11 --grp ip` |
| Разбор логов по расписанию (cron) | `python main.py cron` |


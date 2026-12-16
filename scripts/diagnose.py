"""Получает обезличенную сводку без перенаправлений, прокси и токена в аргументах."""
import argparse
import getpass
import json
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('origin', help='Адрес панели со схемой и портом')
    parser.add_argument('--token-file', help='Личный файл с правами 600')
    parser.add_argument('--trusted-http', action='store_true', help='Разрешить HTTP в доверенной сети')
    args = parser.parse_args()
    target = urllib.parse.urlsplit(args.origin)
    if (target.scheme not in (['https', 'http'] if args.trusted_http else ['https'])
            or not target.hostname or target.username is not None
            or target.path not in ('', '/') or target.query or target.fragment):
        parser.error('Укажите HTTPS-адрес панели без пути или явно разрешите доверенный HTTP')
    if args.token_file:
        with os.fdopen(os.open(args.token_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                parser.error('Нужен собственный обычный файл с правами 600')
            key = f.read(128).strip()
    else:
        key = getpass.getpass('Временный токен диагностики: ').strip()
    if not re.fullmatch('[0-9a-f]{64}', key):
        parser.error('Неверный формат токена')
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(args.origin.rstrip('/') + '/api/v1/diagnostics',
                                 headers={'Authorization': 'Bearer ' + key})
    try:
        with client.open(req, timeout=15) as response:
            print(json.dumps(json.loads(response.read(65536)), ensure_ascii=False, indent=2))
    except urllib.error.HTTPError as error:
        raise SystemExit(f'HTTP {error.code}') from None
    except (OSError, ValueError):
        raise SystemExit('Проверьте адрес панели, доступность сети и формат ответа') from None


if __name__ == '__main__':
    main()

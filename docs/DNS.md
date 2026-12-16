# DNS
По умолчанию redir-host, 1053/TCP и UDP, DNS-over-HTTPS через https://1.1.1.1/dns-query и https://8.8.8.8/dns-query. Локальный Override может заменить секцию dns. listen устанавливает backend. Не направляйте запросы на контейнер или резолвер, пересылающий их обратно. Встроенного обнаружения всех циклов нет. Режим fake-ip заблокирован, так как для синтетических адресов нужен перехват трафика. Не объявляйте клиентам нестандартный порт через обычный DHCP DNS. Используйте локальный forwarder с поддержкой порта.
```yaml
dns:
  enable: true
  ipv6: false
  nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]
  default-nameserver: [9.9.9.9]
  proxy-server-nameserver: [https://8.8.8.8/dns-query]
  respect-rules: false
hosts:
  router.test: 192.0.2.45
```
Проверка с указанным Override
```sh
dig @172.30.0.2 -p 1053 router.test A
dig +tcp @172.30.0.2 -p 1053 router.test A
```

DNS внутри Mihomo обслуживает запросы ядра. Для попадания IPv4 в динамический список mh-targets клиент должен запрашивать домены у DNS MikroTik. Если браузер использует собственный внешний DNS, часть соединений может пройти мимо шлюза. Sniffer видит только попавший в контейнер трафик.

# Thor Scraper

Tor ağı üzerinden .onion adreslerini tarayan,
Go (Golang) ile geliştirilmiş bir otomasyon aracıdır.

## Özellikler
- Tor SOCKS5 proxy desteği
- .onion adresi tarama
- Başarılı HTML içeriklerinin kaydı
- Hata toleranslı tarama
- Özet log raporu

## Çalıştırma
```bash
go run main.go -socks 127.0.0.1:9050 -t 60
```

# nemesscan

[English](README.md)

Microsoft IIS ve IIS üzerinde ASP.NET Framework arar. Yalnızca `GET /` gönderir. İstismar isteği göndermez.

`CVE-2026-142748`, IIS ve ASP.NET Framework işaretleri birlikte görüldüğünde sayılır. `CVE-2026-105519`, Microsoft IIS kendisi tanındığında sayılır. Her iki sayım da exposure candidate kaydıdır, kesin bulgu değildir. Başlıklar 2026-12-08 .NET Framework güncellemesinin veya 2026-12-10 Windows güncellemesinin kurulu olup olmadığını göstermez. `X-AspNet-Version` CLR ailesidir, yama seviyesi değildir.

Yalnızca izin verilen sistemleri tarayın.

## Bulgular

| CVE | Ne zaman sayılır | Başlığın göstermediği güncelleme |
| --- | --- | --- |
| CVE-2026-142748 | Microsoft IIS ve ASP.NET Framework birlikte vardır | 2026-12-08 .NET Framework güvenlik güncellemesi |
| CVE-2026-105519 | Microsoft IIS tanınır; ASP.NET Framework şart değildir | 2026-12-10 Windows güvenlik güncellemesi |

`Microsoft-HTTPAPI` ve IIS’siz ASP.NET Core sayılmaz. Sayım bir exposure candidate kaydıdır. Tarayıcı bir konağı kesin onaylamaz.

## Geliştirici

Cuma KURT <cumakurt@gmail.com>

- https://github.com/cumakurt/nemesscan
- https://www.linkedin.com/in/cuma-kurt-34414917/

## Lisans

Copyright (C) 2026 Cuma KURT

nemesscan, GNU Affero Genel Kamu Lisansı sürüm 3 veya daha sonraki bir sürüm ile özgür yazılımdır. Tam metin [LICENSE](LICENSE) dosyasındadır.

## Kurulum

Go 1.22 veya daha yenisi gerekir. `make install` bu dizinde `./nemesscan` dosyasını derler. İkiliyi başka bir yere kopyalamaz.

1. Go’yu kurun ve sürümü kontrol edin:

```sh
go version
```

Debian veya Kali üzerinde:

```sh
sudo apt install golang-go
```

2. `Makefile` dosyasının bulunduğu proje dizinine girin:

```sh
cd /path/to/nemes
```

3. İkiliyi bu dizinde derleyin:

```sh
make install
```

4. Programın açıldığını kontrol edin:

```sh
./nemesscan --help
```

Programı bu dizinden `./nemesscan` olarak çalıştırın veya dizini `PATH` değişkenine ekleyin.

## Kullanım

```sh
./nemesscan --target 192.0.2.10
./nemesscan --target 192.0.2.0/24
./nemesscan -f targets.txt --port 80,443,8080
./nemesscan --target 192.0.2.10 --port 8080-8082 --json
```

Hedef bir IP adresi, CIDR öneki veya bunları içeren bir dosyadır. Dosyada satır başına bir hedef yazılır. Boş satırlar ve `#` ile başlayan satırlar yok sayılır. Ana makine adı kabul edilmez.

IPv4 önekleri bellekte tek tek açılmaz. Adresler taranırken sırayla dolaşılır. Önekteki her adres, ağ ve yayın adresleri dahil, taranır. `0.0.0.0/0` tüm IPv4 adres alanını kapsadığı için reddedilir.

## Seçenekler

| Seçenek | Anlamı |
| --- | --- |
| `--target`, `-t` | IP veya CIDR. Birden fazla kez verilebilir. |
| `--file`, `-f` | Hedef dosyası. |
| `--port` | Port veya aralık. Varsayılan `80,443,8080`. Listeyi değiştirir. En fazla 128 port. |
| `--connect-timeout` | TCP zaman aşımı. Varsayılan `2s` (100ms–30s). |
| `--timeout` | HTTP parmak izi zaman aşımı. Varsayılan `5s` (100ms–60s). |
| `--concurrency` | Bağlantı havuzu ve parmak izi havuzu için işçi sayısı. Varsayılan 256, en fazla 512. |
| `--json` | Makinece okunur raporu standart çıktıya yazar. |
| `--open-only` | Uyumluluk için durur. Metin rapor zaten port satırı basmaz. |

443 ve 8443 önce HTTPS dener. Diğer portlarda önce HTTP, sonra HTTPS denenir. Yönlendirmeler izlenmez. Yalnızca `GET /` gönderilir. Bağlantılar doğrudan kurulur. Hedefler ham IP olduğu için TLS sertifikası doğrulanmaz.

## Çıktı

Terminalde özet ve ilerleme aynı satırda güncellenir. Satır aşağı akmaz.

Normal bitişte listelenen adresler yalnızca `confirmed` kayıtlardır. Bu tarayıcı iki bulgu için de kesin onay üretmez, bu yüzden o liste boş kalır. Satırda `CVE-2026-142748` ve `CVE-2026-105519` sayıları ayrı görünür.

Ctrl+C taramayı durdurur. O ana kadar bulunan exposure candidate kayıtları saklanır. Her adres `exposure_candidate` ve eşleşen CVE kimlikleriyle yazılır; örnek: `CVE-2026-142748,CVE-2026-105519`.

- 10 veya daha az kayıt aynı satırda yazılır.
- 10’dan fazla kayıt `nemesscan-detected-*.txt` dosyasına yazılır ve satırda dosya yolu kalır.

Bu dosya onaylanmış zafiyet listesi değildir. Kesin onay 10’dan fazla olursa, o liste `nemesscan-affected-*.txt` dosyasına yazılır.

`--json` küçük taramalarda her port kaydını içerir. Yürüyerek taranan bir önekte JSON, sayıları ve exposure candidate kayıtlarını tutar; kapanmış her portu tutmaz.

Renk yalnızca terminalde kullanılır. `NO_COLOR` tanımlıysa veya `TERM=dumb` ise çıktı düz metindir.

## Çıkış kodları

| Kod | Anlamı |
| --- | --- |
| 0 | Tarama bitti veya yardım istendi. |
| 1 | Çalışma veya dosya hatası. |
| 2 | Hatalı komut satırı. |
| 130 | Tarama Ctrl+C veya SIGTERM ile durdu. |

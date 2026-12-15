# nemesscan

[English](README.md)

Microsoft IIS ve IIS üzerinde ASP.NET Framework arar. Varsayılan olarak yalnızca `GET /` gönderir ve istismar isteği göndermez.

`--poc enable` isteğe bağlı bir `CVE-2026-142748` doğrulaması ekler: o CVE'nin istek zincirini gönderir, hedefte `whoami` çalıştırır ve hesap adını geri okur. Bir konak yalnızca tam bir hesap adı döndüğünde `affected` olarak listelenir. Tarayıcının çalıştırabildiği tek komut budur ve `--poc enable` verilmedikçe hiç gönderilmez. Hedefte veri değiştirmez, ancak yine de bir istismar isteğidir: yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemlerde kullanın.

`CVE-2026-142748`, IIS ve ASP.NET Framework işaretleri birlikte görüldüğünde sayılır. `CVE-2026-105519`, Microsoft IIS kendisi tanındığında sayılır. Her iki sayım da exposure candidate kaydıdır, kesin bulgu değildir. Başlıklar 2026-12-08 .NET Framework güncellemesinin veya 2026-12-10 Windows güncellemesinin kurulu olup olmadığını göstermez. `X-AspNet-Version` CLR ailesidir, yama seviyesi değildir.

Yalnızca izin verilen sistemleri tarayın.

## Bulgular

| CVE | Ne zaman sayılır | Başlığın göstermediği güncelleme |
| --- | --- | --- |
| CVE-2026-142748 | Microsoft IIS ve ASP.NET Framework birlikte vardır | 2026-12-08 .NET Framework güvenlik güncellemesi |
| CVE-2026-105519 | Microsoft IIS tanınır; ASP.NET Framework şart değildir | 2026-12-10 Windows güvenlik güncellemesi |

`Microsoft-HTTPAPI` ve IIS’siz ASP.NET Core sayılmaz. Sayım bir exposure candidate kaydıdır. Tarayıcı bir konağı kesin onaylamaz. `--assume-confirmed` yalnızca test için exposure candidate kayıtlarını `confirmed` sayar; güncellemenin eksik olduğunu kanıtlamaz. `affected` ayrıdır: yalnızca tamamlanmış bir `--poc enable` kontrolüyle dolar.

## Bulguyu kapatma

Exposure candidate, ürünün görüldüğü anlamına gelir. Güvenlik güncellemesinin eksik olduğunu kanıtlamaz. Bu tarayıcı istismar isteği göndermediği için `confirmed` 0 kalır; yalnızca `--assume-confirmed` bu sayacı doldurur ve sonucu varsayım olarak işaretler. Emin olmak için o sunucunun güncelleme kaydına bakın. Tespit dosyası, kontrol edilecek sunucuların listesidir.

İki güncelleme de kurulur. Biri diğerinin yerine geçmez.

1. CVE-2026-142748 için, ASP.NET Framework barındıran her sunucuya 2026-12-08 .NET Framework güvenlik güncellemesini kurun. Paket Windows sürümüne göre değişir. [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2026-142748) kaydından seçin.
2. CVE-2026-105519 için, IIS tanınan her sunucuya 2026-12-10 Windows güvenlik güncellemesini kurun. Bu Windows güncellemesi .NET Framework güncellemesini içermez. Sürüme ait paket [CVE-2026-105519 Security Update Guide kaydındadır](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2026-105519).
3. Güncellemeler kurulduktan sonra sunucunun kendisini yeniden başlatın. Yalnızca IIS’i veya uygulama havuzunu yeniden başlatmak güncellemeyi tamamlamaz. İkisi de kurulduysa tek yeniden başlatma ikisini de kapsar.
4. O sunucuda paketlerin kurulu olduğunu ve yeniden başlatmanın bittiğini doğrulayın. Windows Update geçmişini, Microsoft’un yüklü .NET Framework güncellemelerini listeleme yönergesini veya Microsoft Defender Vulnerability Management aracını kullanın. `X-AspNet-Version` ve `Server` başlığı yama seviyesi değildir.

Önce internete açık IIS sunucularını ve hassas uygulama barındıran sunucuları kapatın. Microsoft’un dağıtım notları [CVE-2026-105519 müşteri rehberinde](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) ve [iki kayıt için Defender rehberinde](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) vardır.

Bu iki kayıt, ilgili güncellemeler kuruluysa ve kurulumdan sonra yeniden başlatma tamamlandıysa kapanmıştır. Güncellemelerden biri yoksa veya sunucu kurulumdan sonra yeniden başlamadıysa açık kabul edin.

Klasik ASP.NET sunucusunun ele geçirilmiş olabileceğinden şüpheleniliyorsa, güncelleme çalınmış bir makine anahtarıyla kazanılmış erişimi kaldırmaz. Bu anahtarları değiştirmek için Microsoft’un yönergesini izleyin.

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
| `--assume-confirmed` | Her exposure candidate kaydını `confirmed` sayar. Yalnızca test ve laboratuvar koşuları içindir; başlıklar güncellemenin eksik olduğunu kanıtlamaz. |
| `--poc` | `--poc enable` exposure candidate kayıtlarında `whoami` doğrulamasını çalıştırır ve `affected` değerini doldurur. Başka bir değer kullanım hatasıdır. Varsayılan kapalıdır. |

443 ve 8443 önce HTTPS dener. Diğer portlarda önce HTTP, sonra HTTPS denenir. Yönlendirmeler izlenmez. Yalnızca `GET /` gönderilir. Bağlantılar doğrudan kurulur. Hedefler ham IP olduğu için TLS sertifikası doğrulanmaz.

## Çıktı

Terminalde özet ve ilerleme aynı satırda güncellenir. Satır aşağı akmaz.

Normal bitişte satırda listelenen adresler yalnızca `confirmed` kayıtlardır. Bu tarayıcı başlıklardan kesin onay üretmez, bu yüzden `--assume-confirmed` verilmedikçe o liste boş kalır. Bu anahtar verildiğinde her exposure candidate `confirmed (assumed)` olarak listelenir.

`affected` alanı ve listesi yalnızca `--poc enable` ile vardır. Verilmediğinde ne satırda ne JSON raporunda `affected` değeri bulunur. Verildiğinde bir konak yalnızca doğrulama tam bir hesap adı döndürdüğünde `192.0.2.10:80 affected whoami=<hesap>` olarak görünür; başarısız kontrol `affected` listesine girmez.

Satırda `CVE-2026-142748` ve `CVE-2026-105519` sayıları ayrı görünür.

Bir exposure candidate bulunursa IP, port, CVE kimlikleri ve yanıt ayrıntıları `nemesscan-detected-YYYYMMDD-HHMMSS-<pid>.txt` dosyasına yazılır. Mutlak yol, durum satırının altındaki satırda yazılır. Dosya adındaki damga yerel zamandır ve dosya başlığında da tekrarlanır. Bu satırlar kesin bulgu değildir. `--assume-confirmed` verildiğinde satırlar `confirmed (assumed)` olarak işaretlenir ve dosya başlığı bunun bu anahtardan gelen bir varsayım olduğunu söyler. `--poc enable` verildiğinde satıra `poc: verified whoami=<hesap>` veya başarısızlık nedeni eklenir.

Ctrl+C taramayı durdurur. O ana kadar bulunan exposure candidate kayıtları saklanır. Her adres `exposure_candidate` ve eşleşen CVE kimlikleriyle yazılır; örnek: `CVE-2026-142748,CVE-2026-105519`.

- 10 veya daha az kayıt aynı satırda yazılır.
- 10’dan fazla kayıt `nemesscan-detected-*.txt` dosyasına yazılır ve yol alt satırda yazılır.

Bu dosya onaylanmış zafiyet listesi değildir. `--poc enable` ile 10’dan fazla konak doğrulanırsa, o liste `nemesscan-affected-*.txt` dosyasına her konak için hesap adıyla yazılır.

`--json` küçük taramalarda her port kaydını içerir. Yürüyerek taranan bir önekte JSON, sayıları ve exposure candidate kayıtlarını tutar; kapanmış her portu tutmaz.

Renk yalnızca terminalde kullanılır. `NO_COLOR` tanımlıysa veya `TERM=dumb` ise çıktı düz metindir.

## Çıkış kodları

| Kod | Anlamı |
| --- | --- |
| 0 | Tarama bitti veya yardım istendi. |
| 1 | Çalışma veya dosya hatası. |
| 2 | Hatalı komut satırı. |
| 130 | Tarama Ctrl+C veya SIGTERM ile durdu. |

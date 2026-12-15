# nemesscan

[English](README.md)

Microsoft IIS ve IIS üzerinde ASP.NET Framework arar. Varsayılan olarak yalnızca `GET /` gönderir ve istismar isteği göndermez.

`--poc enable` isteğe bağlı bir `CVE-2026-142748` doğrulaması ekler. IIS ve ASP.NET Framework olarak görünen bir uçta o CVE'nin istek zincirini gönderir, hedefte `whoami` çalıştırır ve hesap adını geri okur. Bir konak yalnızca tam bir hesap adı döndüğünde `affected` olarak listelenir. Tarayıcının çalıştırabildiği tek komut budur ve `--poc enable` verilmedikçe hiç gönderilmez. Hedefte veri değiştirmez, ancak yine de bir istismar isteğidir: yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemlerde kullanın.

`CVE-2026-142748`, IIS ve ASP.NET Framework işaretleri birlikte görüldüğünde sayılır. `CVE-2026-105519`, Microsoft IIS kendisi tanındığında sayılır. Her iki sayım da exposure candidate kaydıdır, kesin bulgu değildir. Başlıklar 2026-12-08 .NET Framework güncellemesinin veya 2026-12-10 Windows güncellemesinin kurulu olup olmadığını göstermez. `X-AspNet-Version` CLR ailesidir, yama seviyesi değildir.

Yalnızca izin verilen sistemleri tarayın.

## Bulgular

| CVE | Ne zaman sayılır | Başlığın göstermediği güncelleme |
| --- | --- | --- |
| CVE-2026-142748 | Microsoft IIS ve ASP.NET Framework birlikte vardır | 2026-12-08 .NET Framework güvenlik güncellemesi |
| CVE-2026-105519 | Microsoft IIS tanınır; ASP.NET Framework şart değildir | 2026-12-10 Windows güvenlik güncellemesi |

`Microsoft-HTTPAPI` ve IIS’siz ASP.NET Core sayılmaz. Sayım bir exposure candidate kaydıdır. Tarayıcı bir konağı kesin onaylamaz. `--assume-confirmed` yalnızca test için exposure candidate kayıtlarını `confirmed` sayar; güncellemenin eksik olduğunu kanıtlamaz. `affected` ayrıdır: yalnızca tamamlanmış bir `--poc enable` kontrolüyle dolar.

## Bulguyu kapatma

Exposure candidate, ürünün görüldüğü anlamına gelir. Güvenlik güncellemesinin eksik olduğunu kanıtlamaz. Başlık kanıtı `confirmed` veya `affected` alanını doldurmaz: `confirmed` yalnızca `--assume-confirmed` ile, `affected` yalnızca tamamlanmış bir `--poc enable` kontrolüyle dolar. Emin olmak için o sunucunun güncelleme kaydına bakın. Tespit dosyası, kontrol edilecek sunucuların listesidir; `affected` satırı kod yürütmenin orada kanıtlandığını söyler, hangi güncellemenin eksik olduğunu söylemez.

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

Dağıtım paketi Go 1.22 veya daha yeni olmalıdır. Daha eskiyse resmi araç zincirini [go.dev/dl](https://go.dev/dl/) adresinden kurun.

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
./nemesscan --target 192.0.2.10 --poc enable
```

Hedef bir IP adresi, CIDR öneki veya bunları içeren bir dosyadır. Dosyada satır başına bir hedef yazılır. Boş satırlar ve `#` ile başlayan satırlar yok sayılır. Ana makine adı kabul edilmez.

IPv4 önekleri bellekte tek tek açılmaz. Adresler taranırken sırayla dolaşılır. Önekteki her adres, ağ ve yayın adresleri dahil, taranır. `0.0.0.0/0` tüm IPv4 adres alanını kapsadığı için reddedilir. IPv6 öneki bellekte açılır ve 65536 adresle sınırlıdır.

## Seçenekler

| Seçenek | Anlamı |
| --- | --- |
| `--target`, `-t` | IP veya CIDR. Birden fazla kez verilebilir. |
| `--file`, `-f` | Hedef dosyası. |
| `--port` | Port veya aralık. Varsayılan `80,443,8080`. Listeyi değiştirir. En fazla 128 port. |
| `--connect-timeout` | TCP zaman aşımı. Varsayılan `2s` (100ms–30s). |
| `--timeout` | Parmak izi ve PoC istekleri için HTTP zaman aşımı. Varsayılan `5s` (100ms–60s). |
| `--concurrency` | Bağlantı havuzu ve parmak izi havuzu için işçi sayısı. Varsayılan 256, en fazla 512. |
| `--json` | Makinece okunur raporu standart çıktıya yazar. |
| `--open-only` | Uyumluluk için durur. Metin rapor zaten port satırı basmaz. |
| `--assume-confirmed` | Her exposure candidate kaydını `confirmed` sayar. Yalnızca test ve laboratuvar koşuları içindir; başlıklar güncellemenin eksik olduğunu kanıtlamaz. |
| `--poc` | `--poc enable` `whoami` doğrulamasını çalıştırır ve `affected` değerini doldurur. Başka bir değer kullanım hatasıdır. Varsayılan kapalıdır. |

443 ve 8443 önce HTTPS dener. Diğer portlarda önce HTTP, sonra HTTPS denenir. Yönlendirmeler izlenmez. Varsayılan olarak yalnızca `GET /` gönderilir; `--poc enable` aşağıda anlatılan iki doğrulama isteğini ekler. Bağlantılar doğrudan kurulur. Hedefler ham IP olduğu için TLS sertifikası doğrulanmaz.

### PoC doğrulaması

`--poc enable` varsayılan olarak kapalıdır ve yalnızca parmak izi Microsoft IIS ile ASP.NET Framework olarak tanımlanan uçlarda çalışır. Yalnızca IIS olan uç, ASP.NET Core ve HTTP yanıtı vermeyen konak atlanır; JSON kaydında `poc` değeri bulunmaz.

Bir doğrulama iki istektir: ilki hedefte `cmd` ile `whoami` başlatır, ikincisi hesap adını geri okur. Komut ikili dosyada sabittir. Farklı bir komut çalıştıran bir seçenek yoktur ve taramayı çalıştıran makinede hiçbir şey çalıştırılmaz. İki istek de istek başına zaman aşımı olarak `--timeout` değerini kullanır.

Bir konak yalnızca geri okunan yanıt komutun eklediği işaretle bitiyorsa ve önündeki metin tek bir Windows hesap adıysa `affected` sayılır. Kesilmiş geçici dosya, hata sayfası, yansıtılan payload veya erişim reddedildi iletisi kabul edilmez; bu yüzden başarısız kontrol `affected` alanını doldurmaz. Başarısızlık nedeni tespit dosyasına `poc: failed (<neden>)` olarak yazılır.

Dolaşılarak taranan bir önekte eşleşen her uç doğrulamayı alır; büyük bir aralık çok sayıda istismar isteği demektir. Yalnızca birkaç konağı doğrulamanız gerekiyorsa `--target` ile tek tek hedef verin.

Başarısız doğrulama çıkış kodunu değiştirmez; biten tarama yine 0 ile çıkar.

## Çıktı

Terminalde özet ve ilerleme aynı satırda güncellenir. Satır aşağı akmaz.

Normal bitişte satırda listelenen adresler yalnızca `confirmed` kayıtlardır. Bu tarayıcı başlıklardan kesin onay üretmez, bu yüzden `--assume-confirmed` verilmedikçe o liste boş kalır. Bu anahtar verildiğinde her exposure candidate `confirmed (assumed)` olarak listelenir.

`affected` alanı ve listesi yalnızca `--poc enable` ile vardır. Verilmediğinde ne satırda ne JSON raporunda `affected` değeri bulunur. Verildiğinde bir konak yalnızca doğrulama tam bir hesap adı döndürdüğünde `192.0.2.10:80 affected whoami=<hesap>` olarak görünür; başarısız kontrol `affected` listesine girmez. Doğrulanan konaklar `confirmed` kayıtlarından önce yazılır ve `--assume-confirmed` onları değiştirmez:

```text
nemesscan  ... confirmed 1  affected 1  192.0.2.10:80 affected whoami=nt authority\system  192.0.2.10:80 confirmed (assumed)
```

Satırda `CVE-2026-142748` ve `CVE-2026-105519` sayıları ayrı görünür.

Bir exposure candidate bulunursa IP, port, CVE kimlikleri ve yanıt ayrıntıları `nemesscan-detected-YYYYMMDD-HHMMSS-<pid>.txt` dosyasına yazılır. Mutlak yol, durum satırının altındaki satırda yazılır. Dosya adındaki damga yerel zamandır ve dosya başlığında da tekrarlanır. Bu satırlar kesin bulgu değildir. `--assume-confirmed` verildiğinde satırlar `confirmed (assumed)` olarak işaretlenir ve dosya başlığı bunun bu anahtardan gelen bir varsayım olduğunu söyler. `--poc enable` verildiğinde satıra `poc: verified whoami=<hesap>` veya başarısızlık nedeni eklenir.

Ctrl+C taramayı durdurur. O ana kadar bulunan exposure candidate kayıtları saklanır. Her adres `exposure_candidate` ve eşleşen CVE kimlikleriyle yazılır; örnek: `CVE-2026-142748,CVE-2026-105519`.

- 10 veya daha az kayıt aynı satırda yazılır.
- 10’dan fazla kayıt `nemesscan-detected-*.txt` dosyasına yazılır ve yol alt satırda yazılır.

Bu dosya onaylanmış zafiyet listesi değildir. `--poc enable` ile 10’dan fazla konak doğrulanırsa, o liste `nemesscan-affected-*.txt` dosyasına her konak için hesap adıyla yazılır. O dosya yalnızca biten tarama için yazılır; Ctrl+C ile durdurulan tarama tespit listesini saklar.

`--json` küçük taramalarda her port kaydını içerir. Yürüyerek taranan bir önekte JSON, sayıları ve exposure candidate kayıtlarını tutar; kapanmış her portu tutmaz.

`--poc enable` ile JSON raporuna üst düzeyde `poc` ve `exploit_probe`, en az bir konak doğrulandığında `counts.affected`, her kayıt için de `verified` veya `failed` değerini taşıyan `poc` eklenir. Doğrulanan kayıt ayrıca `affected: true` ve hesap adını taşıyan `poc_output` içerir. Hiçbir konak doğrulanmadığında `affected` boş değil, hiç yazılmaz. `exploit_probe`, tarayıcıdan en az bir doğrulama isteği çıktığında doğrudur.

Renk yalnızca terminalde kullanılır. `NO_COLOR` tanımlıysa veya `TERM=dumb` ise çıktı düz metindir.

## Çıkış kodları

| Kod | Anlamı |
| --- | --- |
| 0 | Tarama bitti veya yardım istendi. |
| 1 | Çalışma veya dosya hatası. |
| 2 | Hatalı komut satırı. |
| 130 | Tarama Ctrl+C veya SIGTERM ile durdu. |

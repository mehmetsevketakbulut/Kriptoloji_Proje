"""Yerel TCP bağlantılarında dört anahtar dağıtım yöntemini karşılaştırır."""
import asyncio
import csv
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path
from statistics import mean

from anahtar_dagitimi import YONTEMLER, client_handshake, server_handshake


async def olc(yontem, tekrar):
    baglanti = asyncio.Queue()
    sunucu = await asyncio.start_server(
        lambda reader, writer: baglanti.put_nowait((reader, writer)), "127.0.0.1", 0
    )
    async with sunucu:
        istemci_uclari = await asyncio.open_connection(*sunucu.sockets[0].getsockname())
        sunucu_uclari = await baglanti.get()
        sunucu_verisi, istemci_verisi = {}, {}
        try:
            with redirect_stdout(None):
                async with asyncio.TaskGroup() as grup:
                    sol = grup.create_task(server_handshake(*sunucu_uclari, sunucu_verisi, yontem))
                    sag = grup.create_task(client_handshake(*istemci_uclari, istemci_verisi, yontem))
            if sol.result() != sag.result() or len(sol.result()) != 16:
                raise ValueError("Oturum anahtarları doğrulanamadı.")
            for bir, diger in ((sunucu_verisi, istemci_verisi), (istemci_verisi, sunucu_verisi)):
                if bir["gonderilen_bayt"] != diger["alinan_bayt"]:
                    raise ValueError("Gönderilen ve alınan bayt sayıları uyuşmuyor.")
            return {
                "yontem": yontem,
                "tekrar": tekrar,
                "sunucu_uretim_ms": sunucu_verisi["anahtar_uretim_ms"],
                "el_sikisma_ms": sunucu_verisi["anahtar_paylasim_ms"],
                "sunucudan_bayt": sunucu_verisi["gonderilen_bayt"],
                "istemciden_bayt": istemci_verisi["gonderilen_bayt"],
                "toplam_bayt": sunucu_verisi["gonderilen_bayt"] + istemci_verisi["gonderilen_bayt"],
            }
        finally:
            for _, writer in (sunucu_uclari, istemci_uclari):
                writer.close()
                await writer.wait_closed()


async def main():
    if "ML-KEM-768" not in YONTEMLER:
        raise SystemExit("Dört yöntem için ML-KEM destekli cryptography>=48 gerekiyor.")
    satirlar = []
    for tekrar in range(1, 11):
        for yontem in YONTEMLER:
            satirlar.append(await asyncio.wait_for(olc(yontem, tekrar), timeout=15))

    dosya = Path(datetime.now().strftime("olcumler-%Y%m%d-%H%M%S-%f.csv"))
    with dosya.open("x", newline="", encoding="utf-8") as cikti:
        yazici = csv.DictWriter(cikti, fieldnames=satirlar[0].keys())
        yazici.writeheader()
        yazici.writerows(satirlar)
    print(f"Ham ölçümler: {dosya}")
    print("Yöntem       Üretim (ms)   El sıkışma (ms)   Toplam (bayt)")
    for yontem in YONTEMLER:
        grup = [s for s in satirlar if s["yontem"] == yontem]
        uretim = mean(s["sunucu_uretim_ms"] for s in grup)
        sure = mean(s["el_sikisma_ms"] for s in grup)
        boyut = mean(s["toplam_bayt"] for s in grup)
        print(f"{yontem:<12} {uretim:11.4f} {sure:17.4f} {boyut:15.0f}")


if __name__ == "__main__":
    asyncio.run(main())

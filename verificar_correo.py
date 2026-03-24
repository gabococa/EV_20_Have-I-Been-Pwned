import os
import csv
import time
import getpass
import logging
import requests

# LOGGING
logging.basicConfig(
    filename="registro.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

# SECURE READ API KEY
if not os.path.exists("apikey.txt"):
    print("No se encontró el archivo apikey.txt.")
    clave = getpass.getpass("Ingresa tu API key: ")
    with open("apikey.txt", "w") as archivo:
        archivo.write(clave.strip())

with open("apikey.txt", "r") as archivo:
    API_KEY = archivo.read().strip()

# MAIL VERIFICATION
def verificar_correo(correo):
    """Consulta Have I Been Pwned por un correo y guarda resultados en CSV."""
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{correo}"
    headers = {
        "hibp-api-key": API_KEY,
        "User-Agent": "VerificadorCorreo-Escolar"
    }

    try:
        response = requests.get(url, headers=headers, params={"truncateResponse": "false"})

        if response.status_code == 200:
            brechas = response.json()
            logging.info(
                f"Consulta exitosa para {correo}. "
                f"Brechas encontradas: {len(brechas)}"
            )
            print(f"\n[!] {correo} apareció en {len(brechas)} brecha(s).")
            guardar_reporte(correo, brechas)

        elif response.status_code == 404:
            logging.info(
                f"Consulta exitosa para {correo}. No se encontraron brechas."
            )
            print(f"\n[✓] {correo} no aparece en ninguna brecha conocida.")

        elif response.status_code == 401:
            logging.error("Error 401: API key inválida.")
            print("[✗] Error 401: API key inválida. Verifica tu apikey.txt.")

        else:
            logging.error(
                f"Error inesperado. Código de estado: {response.status_code}"
            )
            print(f"[✗] Error inesperado: código {response.status_code}")

    except Exception as e:
        logging.error(f"Excepción al consultar {correo}: {e}")
        print(f"[✗] Ocurrió un error: {e}")


# FUNC SAVE CSV REPORT
def guardar_reporte(correo, brechas):
    """Escribe hasta 3 brechas en reporte.csv."""
    try:
        with open("reporte.csv", "w", newline='', encoding="utf-8") as archivo_csv:
            writer = csv.writer(archivo_csv)
            writer.writerow([
                "Título", "Dominio", "Fecha de Brecha",
                "Datos Comprometidos", "Verificada", "Sensible"
            ])

            for brecha in brechas[:3]:
                datos = ", ".join(brecha.get("DataClasses", []))
                writer.writerow([
                    brecha.get("Title", "N/A"),
                    brecha.get("Domain", "N/A"),
                    brecha.get("BreachDate", "N/A"),
                    datos,
                    brecha.get("IsVerified", "N/A"),
                    brecha.get("IsSensitive", "N/A")
                ])
                time.sleep(10)  # Delay entre brechas para respetar la API

        print(f"[✓] Reporte guardado en reporte.csv")

    except Exception as e:
        logging.error(f"Error al escribir reporte.csv: {e}")
        print(f"[✗] No se pudo guardar el reporte: {e}")


# ENTRY POINT
if __name__ == "__main__":
    print("=" * 45)
    print("  Verificador de Brechas - Have I Been Pwned")
    print("=" * 45)

    correos = []
    print("Ingresa los correos a verificar (deja en blanco para terminar):")

    while True:
        correo = input("Correo: ").strip()
        if not correo:
            break
        correos.append(correo)

    if not correos:
        print("No ingresaste ningún correo. Saliendo.")
    else:
        for correo in correos:
            verificar_correo(correo)

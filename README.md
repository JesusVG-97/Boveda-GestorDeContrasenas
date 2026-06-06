# Boveda - Gestor de contrasenas local

Aplicacion de escritorio para Windows que guarda tus contrasenas de forma segura en tu propio ordenador. Sin servidores, sin internet, sin suscripciones.

## Caracteristicas

- Cifrado AES-256-GCM con derivacion de clave PBKDF2 (150.000 iteraciones)
- Contrasena maestra: solo el hash se guarda localmente, nunca la contrasena en si
- Generador de contrasenas seguras
- Indicador de fortaleza de contrasena
- Categorias: Trabajo, Personal, Banca, Redes, Videojuegos, Otro
- Busqueda en tiempo real
- Importar / Exportar en CSV y JSON
- Sin dependencias en tiempo de ejecucion (un solo .exe)

## Uso rapido (Windows)

### Opcion A: compilar el .exe tu mismo

1. Instala Python desde [python.org](https://www.python.org/downloads/)
   - Durante la instalacion marca **Add Python to PATH**
2. Descarga o clona este repositorio
3. Haz doble clic en `COMPILAR.bat`
4. En 1-2 minutos aparecera `Boveda.exe` en la misma carpeta
5. Muevelo donde quieras y ejecutalo

### Opcion B: ejecutar directamente con Python

```bash
pip install -r requirements.txt
python boveda.py
```

## Donde se guardan los datos

Los datos cifrados se guardan en:

```
C:\Users\TuUsuario\.boveda\vault.enc
```

Nunca se envian a ningun servidor. Todo queda en tu maquina.

## Importar / Exportar

Puedes exportar tus entradas a CSV o JSON desde el panel lateral.
El formato del CSV es:

```
name,user,pass,url,notes,cat
Gmail,usuario@gmail.com,micontrasena,https://gmail.com,,Personal
```

> Advertencia: los archivos exportados contienen las contrasenas en texto plano.
> Borralos o guardalos en un lugar seguro despues de usarlos.

## Seguridad

| Elemento | Implementacion |
|---|---|
| Cifrado | AES-256-GCM |
| Derivacion de clave | PBKDF2-HMAC-SHA256 |
| Iteraciones | 150.000 |
| Verificacion maestra | SHA-256 del hash (solo para login) |
| Almacenamiento | Local, fichero `.enc` en tu carpeta de usuario |

## Requisitos para compilar

- Python 3.10 o superior
- Las dependencias en `requirements.txt`

## Licencia

MIT - libre para uso personal y comercial.

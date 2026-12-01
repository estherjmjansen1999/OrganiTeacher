# ORGANITEACHER

Organizador para docentes con servidor propio: cuentas con correo y contraseña,
horario semanal, tareas y grupos. Sin dependencias: solo Node 22.5 o superior.

## Probar en tu ordenador

```bash
node server.js
```

Abre http://localhost:3000 y crea una cuenta.

## Publicarlo en internet

El servidor necesita un sitio donde estar encendido siempre y un disco que no se
borre (guarda la base de datos SQLite en `DATA_DIR`). Con el `Dockerfile` incluido sirve
cualquier hosting de contenedores (Render, Railway, Fly.io, un VPS...):

1. Sube esta carpeta a un repositorio.
2. Crea un servicio web desde el `Dockerfile`.
3. Añade un disco persistente montado en `/data`.
4. Publícalo detrás de HTTPS (todos esos servicios lo dan). Las cookies de sesión
   se marcan `Secure` automáticamente cuando detectan HTTPS.

## Qué incluye

- Contraseñas con scrypt y sal aleatoria; nunca se guardan en claro.
- Sesiones por cookie `HttpOnly` de 30 días, guardadas como hash en la base de datos.
- Límite de 10 intentos de acceso por 15 minutos (IP + correo).
- Datos de cada usuario separados; solo se leen con su sesión.

## Pendiente (no incluido)

- Recuperar contraseña por correo (necesita un servicio de envío de correos).
- Verificar que el correo es real.
- Copias de seguridad de `DATA_DIR`.

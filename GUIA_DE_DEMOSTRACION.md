# Guía de ejecución y demostración

## Preparación

En una terminal, entre en la carpeta del proyecto, cree el entorno e instale la dependencia:

```bash
cd /ruta/al/proyecto
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

La instalación necesita conexión a Internet. En cada terminal nueva, entre en la carpeta y active el entorno con los dos primeros comandos siguientes:

```bash
cd /ruta/al/proyecto
source .venv/bin/activate
```

## Iniciar las tres partes

1. Primera terminal: `python -m servidor.server --database server.sqlite3`.
2. Segunda terminal: `python -m cliente.ui`. Esta aplicación no abre la base del servidor: habla con el puerto 8765 y escribe cada cuenta en `clients/<usuario>.json`.
3. Tercera terminal: `python -m servidor.admin --database server.sqlite3`. Invente una contraseña de operador de al menos 12 caracteres. No aparece al escribirla. No cierre esa terminal.
4. Abra la aplicación de usuarios en http://127.0.0.1:8766 y el panel del servidor en http://127.0.0.1:8767. Ingrese al panel con la contraseña que acaba de definir.

## Demostrar las conversaciones

1. Abra la aplicación de usuarios en dos ventanas o pestañas. Cada una abre su propia sesión aunque compartan navegador. Escriba la dirección a mano y no copie la que lleva `?sid=`, porque esa pertenece a otra ventana.
2. Cree dos cuentas diferentes, por ejemplo `alice` y `bruno`, y elija para cada una una contraseña distinta de al menos 12 caracteres. Inicie sesión en ambas con la contraseña que acaba de elegir.
3. En **Contactos**, solicite la huella del otro usuario en cada ventana. Compruebe que coincidan por un canal independiente; use **Copiar huella** para pegarla en **Huella confirmada**. Pulse **Verificar** en ambas cuentas.
4. En **Conversaciones**, seleccione al otro contacto y envíe un mensaje desde la primera cuenta. El destinatario lo recibirá automáticamente en unos segundos. Después puede responder.
5. Para observar la cola, envíe un mensaje mientras la otra persona está en Contactos, en Grupos o en otra conversación. El mensaje sigue en **Mensajes cifrados pendientes** y, junto a ese contacto, aparece el número de mensajes sin leer. Cuando abre esa conversación, el mensaje se lee y sale de la cola. Si ya estaba dentro de esa misma conversación, se lee solo.
6. Use **Cerrar sesión** en cada cuenta al terminar.

El mismo usuario no debe abrir dos sesiones a la vez. Para iniciar la primera conversación clásica, una persona envía primero y la otra debe recibir antes de responder. No restaure copias antiguas del estado local ni de `server.sqlite3`.

`cliente/` y `servidor/` son el código. `clients/` son los datos cifrados de cada cuenta. `securechat/` es la criptografía compartida; `python -m securechat.ui` abre la misma aplicación que `python -m cliente.ui`.

## Double Ratchet, acuerdo híbrido y grupos

Estas opciones están en la aplicación web. La consola (`python -m cliente.client`) registra, verifica, envía y recibe la conversación de a dos; no tiene botones para el híbrido ni para los grupos.

1. **Enviar** usa la conversación clásica. Úselo para la demostración de los ataques y de los archivos.
2. **Enviar con Double Ratchet** aparece antes de que exista una conversación. Las dos personas pueden pulsarlo. Los dos primeros mensajes se entregan y los siguientes usan la misma sesión. Si la conversación clásica ya existe, el botón dice **Pasar a Double Ratchet**: cada persona sigue en la sesión clásica hasta que ella lo pulsa. Los mensajes anteriores se conservan.
3. **Enviar con acuerdo híbrido** aparece antes de abrir una conversación. Al iniciar sesión, cada cuenta publica su preclave. Si la otra no la tiene, no se envía un mensaje clásico en su lugar. Después del primer mensaje, las dos personas conservan ese botón: lo que sigue usa las claves derivadas y no vuelve al cifrado clásico. Una conversación clásica ya abierta no cambia a este acuerdo.
4. En **Grupos**, escriba el nombre, busque y seleccione a los otros usuarios y escriba el primer mensaje. Solo aparecen las personas con la huella verificada. La clave del emisor viaja cifrada en las conversaciones de a dos y el historial muestra «Clave de grupo actualizada». Cada mensaje del grupo va en un solo sobre que el servidor guarda hasta que todos lo confirman. La pantalla crea el grupo y envía ese primer mensaje. Quitar a un miembro, para que deje de recibir la clave nueva, está cubierto por las pruebas del programa y esta pantalla no tiene ese botón.

Los límites de cada opción están en `docs/double-ratchet-experimental.md`, `docs/acuerdo-hibrido-experimental.md`, `docs/grupos-experimentales.md` y `docs/adjuntos-experimentales.md`.

## Demostrar los ataques

En el panel del servidor, ejecute cada botón: **Sustituir preclave**, **Modificar mensaje** y **Repetir mensaje**. En cada caso se muestran los valores relevantes y el rechazo. Estos escenarios usan identidades y mensajes de prueba aislados y no alteran las conversaciones reales. Registre o capture los resultados para el anexo del informe.

## Cerrar

Cierre las sesiones y pulse `Ctrl+C` en las tres terminales. La contraseña de operador tendrá que definirse de nuevo al volver a iniciar el panel.

## Interceptar un mensaje real con ambos usuarios conectados

1. Inicie los tres servicios y abra la aplicación en dos ventanas. Inicie sesión con ambos usuarios y verifique sus huellas.
2. El destinatario sale de la conversación con Escape. Desde el emisor, envíe el mensaje: queda en **Mensajes cifrados pendientes**.
3. En el panel, haga clic en la tarjeta de ese mensaje. Ahí se ve el emisor y el destinatario; no hay que escribirlos. La activación solo afecta a ese mensaje, caduca a los dos minutos y puede cancelarse antes.
4. El destinatario abre la conversación. El panel muestra el texto cifrado original y el de la copia alterada, y el destinatario ve una alerta al rechazar la copia modificada.
5. El servidor conserva el mensaje original sin modificaciones. En la siguiente consulta automática, el destinatario recibe el original; esto evita perder mensajes o desincronizar la conversación.

La alteración se aplica exclusivamente a una copia durante la entrega, no a la copia persistida. La prueba no demuestra que el servidor pueda descifrar o modificar un mensaje sin que se detecte.

## Mostrar el tráfico con F12

El navegador solo habla con el cliente local (8766) y con el panel (8767). El cliente es quien cifra y habla con el servidor (8765), así que F12 no ve esa conexión directamente. Por eso cada consulta automática del chat incluye `traffic`: una copia exacta de las últimas 20 solicitudes de mensajes entre ese cliente y el servidor, con el cuerpo y la respuesta tal como viajaron. No incluye la contraseña ni el token.

1. En cada ventana, abra F12 → **Red** (Network), filtre por **Fetch/XHR** y active **Conservar registro** (Preserve log).
2. En el chat aparece cada 3 segundos un `POST` a `127.0.0.1:8766/`. En el último, abra **Vista previa** → `traffic`. Cada entrada tiene `request`, `status`, `body` (lo que envió el cliente) y `response` (lo que devolvió el servidor).
3. Quien envía ve `POST /reserve-send-counter`, el contador que reserva el servidor para no repetir el nonce, y `POST /send` con `envelope.message.ciphertext`. El texto no aparece. Quien recibe ve `GET /inbox?sender=…` con el mismo sobre y `POST /ack` cuando lo aceptó. La **Carga útil** del formulario de envío sí muestra el texto: va del navegador a su propio cliente, en el mismo equipo, y no sale así hacia el servidor.
4. Copia alterada: en el panel, `queue` muestra cada 2 segundos los sobres que guarda el servidor (solo texto cifrado) e `interception` muestra el original y el alterado. En la ventana del destinatario, `traffic` muestra dos `GET /inbox` con el mismo `id`: primero la copia alterada, sin `POST /ack`, y después el original seguido de `POST /ack`. Los dos textos cifrados coinciden con los de `interception`.
5. En `traffic`, `body.envelope.message.protocol` distingue cada modo: `dr-bootstrap-v1` o `double-ratchet` (el cifrado va dentro de `packet`) junto con `POST /reserve-dr-send`; `hybrid-v1` en el primer mensaje híbrido (con `payload`) y `hybrid-session-v1` en los siguientes. En un grupo hay un solo `POST /group-send` con `members` y un sobre sin destinatario; cada miembro hace `GET /group-inbox` y `POST /group-ack`. La clave de emisor viaja en `POST /send` con `group-key-v1`.
6. Pruebas de seguridad: cada botón del panel envía una solicitud `lab`. La **Carga útil** muestra la prueba y el mensaje de ejemplo; la **Vista previa** muestra `steps`, `before`, `after`, `rejected: true` y `explanation`.
7. En **Aplicación** (Application) → **Cookies**, `session` y `admin_session` son HttpOnly y SameSite=Strict. En **Almacenamiento de sesión** está `chat-sid`, la sesión de esa ventana. En **Encabezados** de cualquier respuesta se ven la política de contenido sin scripts en línea, `X-Content-Type-Options: nosniff` y `Cache-Control: no-store`.

## Demostración de adjuntos

1. Inicie los clientes con la misma versión y verifique las huellas entre las dos cuentas.
2. En la conversación, seleccione un archivo de hasta 24 KiB y pulse **Enviar archivo**.
3. El destinatario lo recibe automáticamente y pulsa **Guardar archivo**. Revise la ruta mostrada, bajo `clients/descargas/<usuario>/`. La copia guardada está descifrada.
4. En el panel del servidor, antes de que se entregue, puede observarse el mensaje cifrado. El servidor conoce que es un adjunto y sus metadatos de transporte, pero no su nombre ni contenido en claro.

Clientes antiguos no aceptan adjuntos nuevos: actualice ambos antes de enviarlos. El guardado evita sobrescribir nombres existentes y rechaza enlaces simbólicos en la ruta; no hay borrado de adjuntos desde la aplicación.

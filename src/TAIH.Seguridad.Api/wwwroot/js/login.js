"use strict";
/**
 * Pantalla de login de TAIH Seguridad.
 *
 * Reglas de seguridad (pizarrón):
 *  - XSS: los datos se muestran solo con textContent; nunca innerHTML. La CSP bloquea scripts en línea.
 *  - F12 / cookies / storage: el token vive solo en memoria (variable del módulo); no se guarda en
 *    localStorage, sessionStorage ni cookies. Recargar la página cierra la sesión.
 *  - CSRF: no hay cookies de sesión; el token viaja en la cabecera Authorization y las peticiones van
 *    con credentials: "omit".
 *  - Libertad de navegación: no hay rutas de panel que abrir escribiendo la URL; el panel solo se
 *    muestra después de que el servidor valida el token en GET /api/auth/me.
 */
/** Misma lista blanca que el servidor (FormatoNombreUsuario). Solo mejora la experiencia: el servidor vuelve a validar. */
const PATRON_USUARIO = /^\s*[\p{L}\p{N}._@-]+\s*$/u;
const NOMBRES_MODULO = {
    SEG: "Seguridad Informática",
    URG: "Urgencias",
    ALM: "Almacén",
    BS: "Banco de sangre",
    CE: "Consulta externa",
    EC: "Expediente clínico",
    IMG: "Imagenología",
    PISO: "Piso hospitalario",
    QX: "Quirófano",
    FAR: "Servicio de farmacias",
    TS: "Trabajo social",
};
/** Sesión en memoria. Nada persiste fuera de esta pestaña. */
class Sesion {
    token = null;
    temporizador;
    venceEn = null;
    iniciar(token, expiresInSegundos, alVencer) {
        this.cerrar();
        this.token = token;
        this.venceEn = new Date(Date.now() + expiresInSegundos * 1000);
        this.temporizador = window.setTimeout(alVencer, expiresInSegundos * 1000);
    }
    cerrar() {
        this.token = null;
        this.venceEn = null;
        if (this.temporizador !== undefined)
            window.clearTimeout(this.temporizador);
        this.temporizador = undefined;
    }
    get cabeceraAutorizacion() {
        return this.token ? `Bearer ${this.token}` : null;
    }
    get vencimiento() {
        return this.venceEn;
    }
}
function elemento(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Falta el elemento #${id}`);
    return el;
}
const ui = {
    vistaLogin: elemento("vista-login"),
    vistaPanel: elemento("vista-panel"),
    formulario: elemento("formulario"),
    usuario: elemento("usuario"),
    password: elemento("password"),
    errorUsuario: elemento("error-usuario"),
    errorPassword: elemento("error-password"),
    alerta: elemento("alerta"),
    botonEntrar: elemento("boton-entrar"),
    botonSalir: elemento("boton-salir"),
    tituloPanel: elemento("titulo-panel"),
    vencimiento: elemento("vencimiento"),
    modulos: elemento("modulos"),
    sinModulos: elemento("sin-modulos"),
};
const sesion = new Sesion();
function mostrarAlerta(mensaje) {
    ui.alerta.textContent = mensaje ?? "";
    ui.alerta.hidden = !mensaje;
}
function validar() {
    const usuario = ui.usuario.value;
    let valido = true;
    ui.errorUsuario.textContent = "";
    ui.errorPassword.textContent = "";
    ui.usuario.removeAttribute("aria-invalid");
    ui.password.removeAttribute("aria-invalid");
    if (!usuario.trim()) {
        ui.errorUsuario.textContent = "Escriba su usuario.";
        valido = false;
    }
    else if (!PATRON_USUARIO.test(usuario)) {
        ui.errorUsuario.textContent = "El usuario solo admite letras, números y los caracteres . _ @ -";
        valido = false;
    }
    if (!ui.password.value) {
        ui.errorPassword.textContent = "Escriba su contraseña.";
        valido = false;
    }
    if (ui.errorUsuario.textContent)
        ui.usuario.setAttribute("aria-invalid", "true");
    if (ui.errorPassword.textContent)
        ui.password.setAttribute("aria-invalid", "true");
    return valido;
}
async function leerErrores(respuesta) {
    try {
        const cuerpo = (await respuesta.json());
        return (cuerpo.errors ?? []).map((e) => e.detail).filter(Boolean);
    }
    catch {
        return [];
    }
}
/** Todas las llamadas: mismo origen, sin cookies, sin caché. */
function llamarApi(ruta, opciones = {}) {
    const cabeceras = new Headers(opciones.headers);
    cabeceras.set("Accept", "application/json");
    const autorizacion = sesion.cabeceraAutorizacion;
    if (autorizacion)
        cabeceras.set("Authorization", autorizacion);
    return fetch(ruta, { ...opciones, headers: cabeceras, credentials: "omit", cache: "no-store", redirect: "error" });
}
async function iniciarSesion(evento) {
    evento.preventDefault();
    mostrarAlerta(null);
    if (!validar())
        return;
    ui.botonEntrar.disabled = true;
    ui.botonEntrar.textContent = "Verificando…";
    try {
        const respuesta = await llamarApi("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ nombreUsuario: ui.usuario.value.trim(), password: ui.password.value }),
        });
        if (respuesta.ok) {
            const { data } = (await respuesta.json());
            sesion.iniciar(data.attributes.accessToken, data.attributes.expiresIn, () => cerrarSesion("Su sesión venció. Inicie sesión de nuevo."));
            await mostrarPanel(data.attributes.modulos);
            return;
        }
        switch (respuesta.status) {
            case 401:
                mostrarAlerta("Usuario o contraseña incorrectos, o la cuenta está bloqueada temporalmente.");
                break;
            case 429: {
                const segundos = Number(respuesta.headers.get("Retry-After")) || 60;
                mostrarAlerta(`Demasiados intentos. Espere ${segundos} segundos y vuelva a intentarlo.`);
                break;
            }
            case 403:
                mostrarAlerta("El acceso solo está permitido desde la red del hospital.");
                break;
            case 400:
                mostrarAlerta((await leerErrores(respuesta)).join(" ") || "Revise los datos e intente de nuevo.");
                break;
            default:
                mostrarAlerta("El servicio no está disponible. Intente más tarde.");
        }
    }
    catch {
        mostrarAlerta("No se pudo conectar con el servidor.");
    }
    finally {
        // La contraseña no se queda en el formulario.
        ui.password.value = "";
        ui.botonEntrar.disabled = false;
        ui.botonEntrar.textContent = "Entrar";
    }
}
async function mostrarPanel(modulosDelLogin) {
    // El servidor confirma el token antes de mostrar nada (no basta con tenerlo en el navegador).
    const respuesta = await llamarApi("/api/auth/me");
    if (respuesta.status === 401) {
        cerrarSesion("Su sesión no es válida. Inicie sesión de nuevo.");
        return;
    }
    let nombre = ui.usuario.value.trim();
    let roles = modulosDelLogin.map((m) => m.rol);
    if (respuesta.ok) {
        const { data } = (await respuesta.json());
        nombre = data.nombreUsuario;
        roles = data.roles;
    }
    ui.tituloPanel.textContent = `Hola, ${nombre}`;
    const vence = sesion.vencimiento;
    ui.vencimiento.textContent = vence
        ? `Su sesión vence a las ${vence.toLocaleTimeString("es-MX", { hour: "2-digit", minute: "2-digit" })}.`
        : "";
    pintarModulos(roles);
    ui.vistaLogin.hidden = true;
    ui.vistaPanel.hidden = false;
    ui.botonSalir.focus();
}
function pintarModulos(roles) {
    const porModulo = new Map();
    for (const rol of roles) {
        const separador = rol.indexOf("_");
        const modulo = separador > 0 ? rol.slice(0, separador) : rol;
        const nombreRol = separador > 0 ? rol.slice(separador + 1) : rol;
        porModulo.set(modulo, [...(porModulo.get(modulo) ?? []), nombreRol.replaceAll("_", " ")]);
    }
    ui.modulos.replaceChildren(...[...porModulo.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([modulo, rolesModulo]) => {
        const item = document.createElement("li");
        item.className = "modulo";
        item.append(span("modulo-clave", modulo), span("modulo-nombre", NOMBRES_MODULO[modulo] ?? modulo), span("modulo-roles", rolesModulo.join(" · ")));
        return item;
    }));
    ui.sinModulos.hidden = porModulo.size > 0;
}
/** Crea un span con texto plano: el contenido nunca se interpreta como HTML. */
function span(clase, texto) {
    const el = document.createElement("span");
    el.className = clase;
    el.textContent = texto;
    return el;
}
function cerrarSesion(mensaje = null) {
    sesion.cerrar();
    ui.modulos.replaceChildren();
    ui.tituloPanel.textContent = "";
    ui.vistaPanel.hidden = true;
    ui.vistaLogin.hidden = false;
    mostrarAlerta(mensaje);
    ui.usuario.focus();
}
ui.formulario.addEventListener("submit", (evento) => void iniciarSesion(evento));
ui.botonSalir.addEventListener("click", () => cerrarSesion());

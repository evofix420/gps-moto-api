require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');

const app = express();

// ============================================================================
// CONFIGURACIÓN Y VALIDACIÓN DE ENTORNO
// ============================================================================
const PORT = process.env.PORT || 3000;
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const JWT_SECRET = process.env.JWT_SECRET;
const MOTO_API_KEY = process.env.MOTO_API_KEY;
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const SETUP_MASTER_KEY = process.env.SETUP_MASTER_KEY;

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !JWT_SECRET || !MOTO_API_KEY) {
  console.error('ERROR CRÍTICO: Faltan variables de entorno obligatorias.');
  process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false }
});

app.use(cors());
app.use(express.json());

// ============================================================================
// MIDDLEWARES DE AUTENTICACIÓN Y AUTORIZACIÓN
// ============================================================================

function verificarApiKeyDispositivo(req, res, next) {
  const apiKey = req.headers['x-api-key'];
  if (!apiKey || apiKey !== MOTO_API_KEY) {
    return res.status(401).json({ error: 'API Key de dispositivo inválida o ausente.' });
  }
  next();
}

function verificarToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token de acceso no proporcionado.' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded; // { id, email, rol, admin_id }
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Token expirado o inválido.' });
  }
}

function permitirRoles(...rolesPermitidos) {
  return (req, res, next) => {
    if (!req.user || !rolesPermitidos.includes(req.user.rol)) {
      return res.status(403).json({ error: 'No tienes permisos suficientes para esta operación.' });
    }
    next();
  };
}

function obtenerTenantAdminId(user) {
  if (user.rol === 'admin') return user.id;
  if (user.rol === 'supervisor') return user.admin_id;
  return null; // super_admin
}

// ============================================================================
// SERVICIO DE NOTIFICACIONES TELEGRAM (HTML + COOLDOWN 60s)
// ============================================================================
async function enviarAlertaTelegramFlota(moto, tipoAlerta, latitud, longitud, velocidad) {
  if (!TELEGRAM_BOT_TOKEN) return false;

  try {
    const { data: destinatarios, error } = await supabase
      .from('usuarios')
      .select('id, nombre, telegram_chat_id')
      .eq('activo', true)
      .not('telegram_chat_id', 'is', null)
      .or(`id.eq.${moto.admin_id},admin_id.eq.${moto.admin_id}`);

    if (error || !destinatarios || destinatarios.length === 0) {
      return false;
    }

    const chatIdsUnicos = [...new Set(
      destinatarios
        .map(u => (u.telegram_chat_id || '').trim())
        .filter(id => id.length > 0)
    )];

    if (chatIdsUnicos.length === 0) return false;

    const mapsUrl = `https://www.google.com/maps?q=${latitud},${longitud}`;
    const fechaHora = new Date().toLocaleString('es-PE', { timeZone: 'America/Lima' });

    const mensajeHtml =
      `🚨 <b>ALERTA ANTIRROBO - MOVIL EVOLUTION GPS</b> 🚨\n\n` +
      `🏍️ <b>Unidad:</b> ${moto.placa} (${moto.marca_modelo})\n` +
      `📟 <b>Dispositivo:</b> <code>${moto.codigo_dispositivo}</code>\n` +
      `⚠️ <b>Evento:</b> ${tipoAlerta}\n` +
      `🚀 <b>Velocidad:</b> ${Number(velocidad).toFixed(1)} km/h\n` +
      `🔋 <b>Batería Moto:</b> ${moto.voltaje_bateria ? moto.voltaje_bateria + ' V' : 'N/D'}\n` +
      `📱 <b>Batería GPS:</b> ${moto.bateria_telefono !== null && moto.bateria_telefono !== undefined ? moto.bateria_telefono + '%' : 'N/D'}\n` +
      `🕒 <b>Hora:</b> ${fechaHora}\n\n` +
      `📍 <a href="${mapsUrl}">VER UBICACIÓN EN VIVO EN GOOGLE MAPS</a>`;

    const urlTelegram = `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`;

    const envios = chatIdsUnicos.map(chatId =>
      fetch(urlTelegram, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: chatId,
          text: mensajeHtml,
          parse_mode: 'HTML',
          disable_web_page_preview: false
        })
      })
    );

    await Promise.allSettled(envios);
    return true;
  } catch (err) {
    console.error('Error enviando notificación Telegram:', err.message);
    return false;
  }
}

// ============================================================================
// ENDPOINT DE SALUD (HEALTH CHECK PARA RENDER)
// ============================================================================
app.get('/', (req, res) => {
  res.json({
    servicio: 'MOVIL EVOLUTION GPS API',
    estado: 'OPERATIVO',
    timestamp: new Date().toISOString()
  });
});

// ============================================================================
// 1. AUTENTICACIÓN, PERFIL Y CAMBIO DE CONTRASEÑA
// ============================================================================

app.post('/api/auth/setup-admin', async (req, res) => {
  try {
    const { setup_key, nombre, email, password, telegram_chat_id } = req.body;

    if (!SETUP_MASTER_KEY || setup_key !== SETUP_MASTER_KEY) {
      return res.status(403).json({ error: 'Clave maestra de configuración inválida.' });
    }

    if (!nombre || !email || !password) {
      return res.status(400).json({ error: 'Nombre, email y password son obligatorios.' });
    }

    const { data: rolSuper, error: rolErr } = await supabase
      .from('roles')
      .select('id')
      .eq('nombre', 'super_admin')
      .single();

    if (rolErr || !rolSuper) {
      return res.status(500).json({ error: 'No se encontró el rol super_admin en la base de datos.' });
    }

    const { data: existentes } = await supabase
      .from('usuarios')
      .select('id')
      .eq('rol_id', rolSuper.id)
      .limit(1);

    if (existentes && existentes.length > 0) {
      return res.status(409).json({ error: 'Ya existe un super_admin registrado en el sistema.' });
    }

    const password_hash = await bcrypt.hash(password, 10);

    const { data: nuevoAdmin, error: insertErr } = await supabase
      .from('usuarios')
      .insert([{
        nombre: nombre.trim(),
        email: email.trim().toLowerCase(),
        password_hash,
        rol_id: rolSuper.id,
        admin_id: null,
        telegram_chat_id: telegram_chat_id || null,
        activo: true
      }])
      .select('id, nombre, email, telegram_chat_id, created_at')
      .single();

    if (insertErr) {
      return res.status(400).json({ error: insertErr.message });
    }

    return res.status(201).json({
      mensaje: 'Super Administrador creado exitosamente.',
      usuario: { ...nuevoAdmin, rol: 'super_admin' }
    });
  } catch (err) {
    return res.status(500).json({ error: 'Error interno en setup-admin.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Ingresa correo y contraseña.' });
    }

    const { data: usuario, error } = await supabase
      .from('usuarios')
      .select('id, nombre, email, password_hash, rol_id, admin_id, telegram_chat_id, activo, roles(nombre)')
      .eq('email', email.trim().toLowerCase())
      .single();

    if (error || !usuario) {
      return res.status(401).json({ error: 'Credenciales inválidas.' });
    }

    if (!usuario.activo) {
      return res.status(403).json({ error: 'Esta cuenta se encuentra desactivada.' });
    }

    const passwordValido = await bcrypt.compare(password, usuario.password_hash);
    if (!passwordValido) {
      return res.status(401).json({ error: 'Credenciales inválidas.' });
    }

    const rolNombre = usuario.roles.nombre;
    const payload = {
      id: usuario.id,
      email: usuario.email,
      rol: rolNombre,
      admin_id: usuario.admin_id
    };

    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '24h' });

    return res.json({
      token,
      usuario: {
        id: usuario.id,
        nombre: usuario.nombre,
        email: usuario.email,
        rol: rolNombre,
        admin_id: usuario.admin_id,
        telegram_chat_id: usuario.telegram_chat_id
      }
    });
  } catch (err) {
    return res.status(500).json({ error: 'Error interno en el inicio de sesión.' });
  }
});

app.get('/api/auth/perfil', verificarToken, async (req, res) => {
  try {
    const { data: usuario, error } = await supabase
      .from('usuarios')
      .select('id, nombre, email, rol_id, admin_id, telegram_chat_id, activo, created_at, roles(nombre)')
      .eq('id', req.user.id)
      .single();

    if (error || !usuario) {
      return res.status(404).json({ error: 'Usuario no encontrado.' });
    }

    return res.json({
      id: usuario.id,
      nombre: usuario.nombre,
      email: usuario.email,
      rol: usuario.roles.nombre,
      admin_id: usuario.admin_id,
      telegram_chat_id: usuario.telegram_chat_id,
      created_at: usuario.created_at
    });
  } catch (err) {
    return res.status(500).json({ error: 'Error al obtener perfil.' });
  }
});

// Cambiar contraseña del usuario autenticado
app.post('/api/auth/cambiar-password', verificarToken, async (req, res) => {
  try {
    const { password_actual, password_nueva } = req.body;
    if (!password_actual || !password_nueva || password_nueva.length < 6) {
      return res.status(400).json({ error: 'Ingresa la clave actual y una nueva clave de mínimo 6 caracteres.' });
    }

    const { data: usuario, error } = await supabase
      .from('usuarios')
      .select('id, password_hash')
      .eq('id', req.user.id)
      .single();

    if (error || !usuario) {
      return res.status(404).json({ error: 'Usuario no encontrado.' });
    }

    const valido = await bcrypt.compare(password_actual, usuario.password_hash);
    if (!valido) {
      return res.status(401).json({ error: 'La contraseña actual es incorrecta.' });
    }

    const nuevoHash = await bcrypt.hash(password_nueva, 10);
    const { error: updErr } = await supabase
      .from('usuarios')
      .update({ password_hash: nuevoHash })
      .eq('id', req.user.id);

    if (updErr) return res.status(400).json({ error: updErr.message });

    return res.json({ mensaje: 'Contraseña actualizada correctamente.' });
  } catch (err) {
    return res.status(500).json({ error: 'Error interno al cambiar contraseña.' });
  }
});

// ============================================================================
// 2. GESTIÓN JERÁRQUICA DE USUARIOS
// ============================================================================

app.get('/api/usuarios', verificarToken, permitirRoles('super_admin', 'admin'), async (req, res) => {
  try {
    let query = supabase
      .from('usuarios')
      .select('id, nombre, email, rol_id, admin_id, telegram_chat_id, activo, created_at, roles(nombre)')
      .order('created_at', { ascending: false });

    if (req.user.rol === 'admin') {
      query = query.eq('admin_id', req.user.id);
    }

    const { data, error } = await query;
    if (error) return res.status(400).json({ error: error.message });

    const formateados = data.map(u => ({
      id: u.id,
      nombre: u.nombre,
      email: u.email,
      rol: u.roles ? u.roles.nombre : null,
      admin_id: u.admin_id,
      telegram_chat_id: u.telegram_chat_id,
      activo: u.activo,
      created_at: u.created_at
    }));

    return res.json(formateados);
  } catch (err) {
    return res.status(500).json({ error: 'Error al listar usuarios.' });
  }
});

app.post('/api/usuarios', verificarToken, permitirRoles('super_admin', 'admin'), async (req, res) => {
  try {
    const { nombre, email, password, rol, admin_id, telegram_chat_id } = req.body;

    if (!nombre || !email || !password || !rol) {
      return res.status(400).json({ error: 'Nombre, email, password y rol son obligatorios.' });
    }

    let rolDestino = rol.trim();
    let adminIdAsignado = null;

    if (req.user.rol === 'admin') {
      if (rolDestino !== 'supervisor') {
        return res.status(403).json({ error: 'Un administrador solo puede crear cuentas de supervisor.' });
      }
      adminIdAsignado = req.user.id;
    } else if (req.user.rol === 'super_admin') {
      if (!['super_admin', 'admin', 'supervisor'].includes(rolDestino)) {
        return res.status(400).json({ error: 'Rol no válido.' });
      }
      if (rolDestino === 'supervisor') {
        if (!admin_id) {
          return res.status(400).json({ error: 'Debes indicar el admin_id al crear un supervisor.' });
        }
        adminIdAsignado = Number(admin_id);
      }
    }

    const { data: rolObj, error: rolErr } = await supabase
      .from('roles')
      .select('id')
      .eq('nombre', rolDestino)
      .single();

    if (rolErr || !rolObj) {
      return res.status(400).json({ error: 'El rol especificado no existe.' });
    }

    const password_hash = await bcrypt.hash(password, 10);

    const { data: creado, error: insertErr } = await supabase
      .from('usuarios')
      .insert([{
        nombre: nombre.trim(),
        email: email.trim().toLowerCase(),
        password_hash,
        rol_id: rolObj.id,
        admin_id: adminIdAsignado,
        telegram_chat_id: telegram_chat_id ? telegram_chat_id.trim() : null,
        activo: true
      }])
      .select('id, nombre, email, admin_id, telegram_chat_id, activo, created_at')
      .single();

    if (insertErr) {
      return res.status(400).json({ error: insertErr.message });
    }

    return res.status(201).json({
      ...creado,
      rol: rolDestino
    });
  } catch (err) {
    return res.status(500).json({ error: 'Error al crear usuario.' });
  }
});

// Editar usuario completo (nombre, email, rol, telegram_chat_id, password opcional)
app.put('/api/usuarios/:id', verificarToken, permitirRoles('super_admin', 'admin'), async (req, res) => {
  try {
    const targetId = Number(req.params.id);
    const { nombre, email, rol, telegram_chat_id, password, activo, admin_id } = req.body;

    if (req.user.rol === 'admin') {
      const { data: targetUser } = await supabase
        .from('usuarios')
        .select('admin_id')
        .eq('id', targetId)
        .single();
      if (!targetUser || targetUser.admin_id !== req.user.id) {
        return res.status(403).json({ error: 'No autorizado para editar este usuario.' });
      }
    }

    const actualizaciones = {};
    if (nombre) actualizaciones.nombre = nombre.trim();
    if (email) actualizaciones.email = email.trim().toLowerCase();
    if (telegram_chat_id !== undefined) {
      actualizaciones.telegram_chat_id = telegram_chat_id ? telegram_chat_id.trim() : null;
    }
    if (typeof activo === 'boolean') actualizaciones.activo = activo;

    if (rol) {
      const rolNormalizado = req.user.rol === 'admin' ? 'supervisor' : rol.trim();
      const { data: rolObj } = await supabase
        .from('roles')
        .select('id')
        .eq('nombre', rolNormalizado)
        .single();
      if (rolObj) actualizaciones.rol_id = rolObj.id;
      if (req.user.rol === 'super_admin') {
        actualizaciones.admin_id = rolNormalizado === 'supervisor' && admin_id ? Number(admin_id) : null;
      }
    }

    if (password && password.trim().length >= 6) {
      actualizaciones.password_hash = await bcrypt.hash(password.trim(), 10);
    }

    const { data, error } = await supabase
      .from('usuarios')
      .update(actualizaciones)
      .eq('id', targetId)
      .select('id, nombre, email, admin_id, telegram_chat_id, activo, created_at')
      .single();

    if (error) return res.status(400).json({ error: error.message });

    return res.json({ ...data, rol: rol || undefined });
  } catch (err) {
    return res.status(500).json({ error: 'Error al actualizar usuario.' });
  }
});

app.patch('/api/usuarios/:id/telegram', verificarToken, async (req, res) => {
  try {
    const targetId = Number(req.params.id);
    const { telegram_chat_id } = req.body;

    if (req.user.id !== targetId && req.user.rol !== 'super_admin') {
      if (req.user.rol === 'admin') {
        const { data: subUsuario } = await supabase
          .from('usuarios')
          .select('admin_id')
          .eq('id', targetId)
          .single();
        if (!subUsuario || subUsuario.admin_id !== req.user.id) {
          return res.status(403).json({ error: 'No autorizado para modificar este usuario.' });
        }
      } else {
        return res.status(403).json({ error: 'No autorizado.' });
      }
    }

    const { data, error } = await supabase
      .from('usuarios')
      .update({ telegram_chat_id: telegram_chat_id ? telegram_chat_id.trim() : null })
      .eq('id', targetId)
      .select('id, nombre, email, telegram_chat_id')
      .single();

    if (error) return res.status(400).json({ error: error.message });

    return res.json(data);
  } catch (err) {
    return res.status(500).json({ error: 'Error al actualizar Telegram Chat ID.' });
  }
});

app.delete('/api/usuarios/:id', verificarToken, permitirRoles('super_admin', 'admin'), async (req, res) => {
  try {
    const targetId = Number(req.params.id);
    if (targetId === req.user.id) {
      return res.status(400).json({ error: 'No puedes eliminar tu propia cuenta.' });
    }

    let query = supabase.from('usuarios').delete().eq('id', targetId);
    if (req.user.rol === 'admin') {
      query = query.eq('admin_id', req.user.id);
    }

    const { error } = await query;
    if (error) return res.status(400).json({ error: error.message });

    return res.json({ mensaje: 'Usuario eliminado correctamente.' });
  } catch (err) {
    return res.status(500).json({ error: 'Error al eliminar usuario.' });
  }
});

// ============================================================================
// 3. CRUD DE MOTOCICLETAS Y CONTROL DE VIGILANCIA / BLOQUEO
// ============================================================================

app.get('/api/motos', verificarToken, async (req, res) => {
  try {
    let query = supabase
      .from('motos')
      .select('*')
      .eq('activo', true)
      .order('id', { ascending: true });

    const tenantAdminId = obtenerTenantAdminId(req.user);
    if (tenantAdminId !== null) {
      query = query.eq('admin_id', tenantAdminId);
    }

    const { data, error } = await query;
    if (error) return res.status(400).json({ error: error.message });

    return res.json(data);
  } catch (err) {
    return res.status(500).json({ error: 'Error al obtener motocicletas.' });
  }
});

app.post('/api/motos', verificarToken, permitirRoles('super_admin', 'admin'), async (req, res) => {
  try {
    const {
      admin_id,
      codigo_dispositivo,
      placa,
      marca_modelo,
      color,
      conductor_nombre,
      conductor_telefono
    } = req.body;

    if (!codigo_dispositivo || !placa || !marca_modelo) {
      return res.status(400).json({ error: 'codigo_dispositivo, placa y marca_modelo son obligatorios.' });
    }

    const ownerAdminId = req.user.rol === 'admin' ? req.user.id : Number(admin_id);
    if (!ownerAdminId) {
      return res.status(400).json({ error: 'Debes especificar el admin_id propietario de la unidad.' });
    }

    const { data, error } = await supabase
      .from('motos')
      .insert([{
        admin_id: ownerAdminId,
        codigo_dispositivo: codigo_dispositivo.trim().toUpperCase(),
        placa: placa.trim().toUpperCase(),
        marca_modelo: marca_modelo.trim(),
        color: color ? color.trim() : null,
        conductor_nombre: conductor_nombre ? conductor_nombre.trim() : null,
        conductor_telefono: conductor_telefono ? conductor_telefono.trim() : null
      }])
      .select('*')
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    return res.status(201).json(data);
  } catch (err) {
    return res.status(500).json({ error: 'Error al registrar motocicleta.' });
  }
});

app.put('/api/motos/:id', verificarToken, permitirRoles('super_admin', 'admin'), async (req, res) => {
  try {
    const motoId = Number(req.params.id);
    const {
      admin_id,
      codigo_dispositivo,
      placa,
      marca_modelo,
      color,
      conductor_nombre,
      conductor_telefono
    } = req.body;

    const actualizaciones = {};
    if (codigo_dispositivo) actualizaciones.codigo_dispositivo = codigo_dispositivo.trim().toUpperCase();
    if (placa) actualizaciones.placa = placa.trim().toUpperCase();
    if (marca_modelo) actualizaciones.marca_modelo = marca_modelo.trim();
    if (color !== undefined) actualizaciones.color = color ? color.trim() : null;
    if (conductor_nombre !== undefined) actualizaciones.conductor_nombre = conductor_nombre ? conductor_nombre.trim() : null;
    if (conductor_telefono !== undefined) actualizaciones.conductor_telefono = conductor_telefono ? conductor_telefono.trim() : null;
    if (req.user.rol === 'super_admin' && admin_id) {
      actualizaciones.admin_id = Number(admin_id);
    }

    let query = supabase.from('motos').update(actualizaciones).eq('id', motoId);
    if (req.user.rol === 'admin') {
      query = query.eq('admin_id', req.user.id);
    }

    const { data, error } = await query.select('*').single();
    if (error) return res.status(400).json({ error: error.message });

    return res.json(data);
  } catch (err) {
    return res.status(500).json({ error: 'Error al actualizar motocicleta.' });
  }
});

app.delete('/api/motos/:id', verificarToken, permitirRoles('super_admin', 'admin'), async (req, res) => {
  try {
    const motoId = Number(req.params.id);
    let query = supabase.from('motos').delete().eq('id', motoId);
    if (req.user.rol === 'admin') {
      query = query.eq('admin_id', req.user.id);
    }

    const { error } = await query;
    if (error) return res.status(400).json({ error: error.message });

    return res.json({ mensaje: 'Motocicleta eliminada correctamente.' });
  } catch (err) {
    return res.status(500).json({ error: 'Error al eliminar motocicleta.' });
  }
});

app.patch('/api/motos/:id/vigilancia', verificarToken, async (req, res) => {
  try {
    const motoId = Number(req.params.id);
    const { modo_vigilancia } = req.body;

    if (typeof modo_vigilancia !== 'boolean') {
      return res.status(400).json({ error: 'El campo modo_vigilancia debe ser booleano.' });
    }

    let query = supabase
      .from('motos')
      .update({
        modo_vigilancia,
        ...(modo_vigilancia === false ? { en_movimiento: false } : {})
      })
      .eq('id', motoId);

    const tenantAdminId = obtenerTenantAdminId(req.user);
    if (tenantAdminId !== null) {
      query = query.eq('admin_id', tenantAdminId);
    }

    const { data, error } = await query.select('*').single();
    if (error || !data) {
      return res.status(404).json({ error: 'Motocicleta no encontrada o sin acceso.' });
    }

    return res.json(data);
  } catch (err) {
    return res.status(500).json({ error: 'Error al cambiar modo vigilancia.' });
  }
});

app.patch('/api/motos/:id/bloqueo-motor', verificarToken, permitirRoles('super_admin', 'admin'), async (req, res) => {
  try {
    const motoId = Number(req.params.id);
    const { motor_bloqueado } = req.body;

    if (typeof motor_bloqueado !== 'boolean') {
      return res.status(400).json({ error: 'El campo motor_bloqueado debe ser booleano.' });
    }

    let query = supabase
      .from('motos')
      .update({ motor_bloqueado })
      .eq('id', motoId);

    if (req.user.rol === 'admin') {
      query = query.eq('admin_id', req.user.id);
    }

    const { data, error } = await query.select('*').single();
    if (error || !data) {
      return res.status(404).json({ error: 'Motocicleta no encontrada o sin acceso.' });
    }

    return res.json(data);
  } catch (err) {
    return res.status(500).json({ error: 'Error al cambiar bloqueo de motor.' });
  }
});

app.get('/api/motos/:id/historial', verificarToken, async (req, res) => {
  try {
    const motoId = Number(req.params.id);
    const limite = Math.min(Number(req.query.limite) || 100, 500);

    let motoQuery = supabase.from('motos').select('id').eq('id', motoId);
    const tenantAdminId = obtenerTenantAdminId(req.user);
    if (tenantAdminId !== null) {
      motoQuery = motoQuery.eq('admin_id', tenantAdminId);
    }

    const { data: motoExistente } = await motoQuery.single();
    if (!motoExistente) {
      return res.status(404).json({ error: 'Motocicleta no encontrada o sin acceso.' });
    }

    const { data, error } = await supabase
      .from('ubicaciones_moto')
      .select('id, latitud, longitud, velocidad, rumbo, voltaje_bateria, impacto_detectado, created_at')
      .eq('moto_id', motoId)
      .order('created_at', { ascending: false })
      .limit(limite);

    if (error) return res.status(400).json({ error: error.message });

    return res.json(data);
  } catch (err) {
    return res.status(500).json({ error: 'Error al consultar historial.' });
  }
});

// ============================================================================
// 4. ENDPOINTS DE TELEMETRÍA PARA APK ANDROID (MOTO_API_KEY)
// ============================================================================

app.post('/api/gps/registrar', verificarApiKeyDispositivo, async (req, res) => {
  try {
    const {
      codigo_dispositivo,
      latitud,
      longitud,
      velocidad = 0,
      rumbo = 0,
      voltaje_bateria = null,
      bateria_telefono = null,
      impacto_detectado = false
    } = req.body;

    if (!codigo_dispositivo || latitud === undefined || longitud === undefined) {
      return res.status(400).json({ error: 'codigo_dispositivo, latitud y longitud son obligatorios.' });
    }

    const codigoNormalizado = codigo_dispositivo.trim().toUpperCase();

    const { data: moto, error: motoErr } = await supabase
      .from('motos')
      .select('*')
      .eq('codigo_dispositivo', codigoNormalizado)
      .eq('activo', true)
      .single();

    if (motoErr || !moto) {
      return res.status(404).json({ error: `Dispositivo ${codigoNormalizado} no registrado.` });
    }

    const velNum = Number(velocidad) || 0;
    const impactoBool = Boolean(impacto_detectado);
    const enMovimientoActual = velNum > 3.0 || impactoBool;
    const ahora = new Date();

    await supabase.from('ubicaciones_moto').insert([{
      moto_id: moto.id,
      latitud: Number(latitud),
      longitud: Number(longitud),
      velocidad: velNum,
      rumbo: Number(rumbo) || 0,
      voltaje_bateria: voltaje_bateria !== null ? Number(voltaje_bateria) : moto.voltaje_bateria,
      bateria_telefono: bateria_telefono !== null ? Math.round(Number(bateria_telefono)) : moto.bateria_telefono,
      impacto_detectado: impactoBool
    }]);

    let alertaDisparada = false;
    let ultimaAlertaTimestamp = moto.ultima_alerta_telegram;

    if (moto.modo_vigilancia && enMovimientoActual) {
      const ultimaAlertaDate = moto.ultima_alerta_telegram ? new Date(moto.ultima_alerta_telegram) : null;
      const segundosTranscurridos = ultimaAlertaDate
        ? (ahora.getTime() - ultimaAlertaDate.getTime()) / 1000
        : 9999;

      if (segundosTranscurridos >= 60) {
        const tipoEvento = impactoBool
          ? 'GOLPE / INCLINACIÓN DETECTADA (MPU6050)'
          : 'MOVIMIENTO NO AUTORIZADO EN MODO VIGILANCIA';

        const enviado = await enviarAlertaTelegramFlota(
          { ...moto, voltaje_bateria: voltaje_bateria ?? moto.voltaje_bateria },
          tipoEvento,
          latitud,
          longitud,
          velNum
        );

        await supabase.from('alertas_movimiento').insert([{
          moto_id: moto.id,
          tipo_alerta: impactoBool ? 'IMPACTO_MPU6050' : 'MOVIMIENTO_NO_AUTORIZADO',
          mensaje: `${tipoEvento} - Velocidad: ${velNum.toFixed(1)} km/h`,
          latitud: Number(latitud),
          longitud: Number(longitud),
          velocidad: velNum,
          notificado_telegram: enviado
        }]);

        ultimaAlertaTimestamp = ahora.toISOString();
        alertaDisparada = true;
      }
    }

    const { data: motoActualizada, error: updateErr } = await supabase
      .from('motos')
      .update({
        ultima_latitud: Number(latitud),
        ultima_longitud: Number(longitud),
        ultima_velocidad: velNum,
        voltaje_bateria: voltaje_bateria !== null ? Number(voltaje_bateria) : moto.voltaje_bateria,
        bateria_telefono: bateria_telefono !== null ? Math.round(Number(bateria_telefono)) : moto.bateria_telefono,
        en_movimiento: enMovimientoActual,
        ultima_conexion: ahora.toISOString(),
        ultima_alerta_telegram: ultimaAlertaTimestamp
      })
      .eq('id', moto.id)
      .select('id, codigo_dispositivo, modo_vigilancia, motor_bloqueado, en_movimiento')
      .single();

    if (updateErr) {
      return res.status(500).json({ error: updateErr.message });
    }

    return res.json({
      ok: true,
      alerta_disparada: alertaDisparada,
      comandos: {
        modo_vigilancia: motoActualizada.modo_vigilancia,
        motor_bloqueado: motoActualizada.motor_bloqueado
      }
    });
  } catch (err) {
    console.error('Error en /api/gps/registrar:', err);
    return res.status(500).json({ error: 'Error procesando telemetría GPS.' });
  }
});

app.get('/api/motos/estado/:codigo_dispositivo', verificarApiKeyDispositivo, async (req, res) => {
  try {
    const codigoNormalizado = req.params.codigo_dispositivo.trim().toUpperCase();

    const { data: moto, error } = await supabase
      .from('motos')
      .select('id, codigo_dispositivo, placa, modo_vigilancia, motor_bloqueado, en_movimiento, ultima_conexion')
      .eq('codigo_dispositivo', codigoNormalizado)
      .eq('activo', true)
      .single();

    if (error || !moto) {
      return res.status(404).json({ error: 'Dispositivo no encontrado.' });
    }

    return res.json(moto);
  } catch (err) {
    return res.status(500).json({ error: 'Error al consultar estado del dispositivo.' });
  }
});

// ============================================================================
// INICIO DEL SERVIDOR
// ============================================================================
app.listen(PORT, () => {
  console.log(`🚀 MOVIL EVOLUTION GPS Backend corriendo en puerto ${PORT}`);
});
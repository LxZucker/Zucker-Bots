require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const app = express();
const db = new Pool();
app.use(helmet());
app.use(cors({origin:'https://zucker-bots.vercel.app'}));
app.use(express.json({limit:'256kb'}));

const limiter = rateLimit({windowMs:900000,limit:20});
const hash = t => crypto.createHash('sha256').update(t).digest('hex');

function accountData(a) {
  return {
    id:a.id, username:a.username, role:a.role,
    status:a.status, validUntil:a.zucker_valid_until,
    validityType:a.zucker_validity_type
  };
}

async function auth(req,res,next) {
  try {
    const token=(req.headers.authorization||'').replace(/^Bearer /,'');
    if(!token) return res.status(401).json({error:'Sessão não informada.'});
    const r=await db.query(`
      SELECT a.*,s.id AS session_id
      FROM account_sessions s JOIN accounts a ON a.id=s.user_id
      WHERE s.token_hash=$1 AND s.revoked_at IS NULL
      AND s.expires_at>NOW() LIMIT 1
    `,[hash(token)]);
    if(!r.rowCount) return res.status(401).json({error:'Sessão inválida.'});
    const a=r.rows[0];
    if(a.status!=='active') return res.status(403).json({error:'Conta inativa.'});
    if(a.zucker_suspended_until && new Date(a.zucker_suspended_until)>new Date())
      return res.status(403).json({error:'Conta suspensa.'});
    if(a.role!=='admin'&&(!a.zucker_valid_until||new Date(a.zucker_valid_until)<=new Date()))
      return res.status(403).json({error:'Validade expirada.'});
    req.account=a; req.sessionId=a.session_id; next();
  } catch(e) {
    console.error(e); res.status(500).json({error:'Erro interno.'});
  }
}

async function authPanel(req,res,next) {
  try {
    const token=(req.headers.authorization||'').replace(/^Bearer /,'');
    if(!token) return res.status(401).json({error:'Sessão não informada.'});
    const r=await db.query(`
      SELECT a.*,s.id AS session_id
      FROM account_sessions s JOIN accounts a ON a.id=s.user_id
      WHERE s.token_hash=$1 AND s.revoked_at IS NULL
      AND s.expires_at>NOW() LIMIT 1
    `,[hash(token)]);
    if(!r.rowCount) return res.status(401).json({error:'Sessão inválida.'});
    const a=r.rows[0];
    if(a.status!=='active')
      return res.status(403).json({error:'Conta inativa.'});
    if(a.zucker_suspended_until && new Date(a.zucker_suspended_until)>new Date())
      return res.status(403).json({error:'Conta suspensa.'});
    if(a.role!=='admin'&&(!a.zucker_valid_until||new Date(a.zucker_valid_until)<=new Date()))
      return res.status(403).json({error:'Validade expirada.'});
    req.account=a; req.sessionId=a.session_id; next();
  } catch(e) {
    console.error(e); res.status(500).json({error:'Erro interno.'});
  }
}

app.get('/health',async(req,res)=>{
  try { await db.query('SELECT 1'); res.json({online:true,database:true}); }
  catch(e) { res.status(503).json({online:false,database:false}); }
});


app.get('/api/settings',authPanel,async(req,res)=>{
  try{
    const r=await db.query(
      'SELECT * FROM bot_settings WHERE user_id=$1 LIMIT 1',
      [req.account.id]
    );
    res.json({success:true,settings:r.rows[0]||null});
  }catch(e){
    console.error('[SETTINGS GET]',e);
    res.status(500).json({error:'Erro ao carregar configurações.'});
  }
});

app.put('/api/settings',authPanel,async(req,res)=>{
  try{
    const b=req.body||{};
    const arr=(v)=>JSON.stringify(Array.isArray(v)?v:[]);
    const prefix=String(b.prefix||'#').trim();
    const owner=String(b.owner_number||'').replace(/\D/g,'')||null;
    const mode=b.auto_reply_mode==='command'?'command':'manual';
    const command=String(b.auto_reply_command||'').trim().toLowerCase();

    if(!prefix||/\s/.test(prefix)||prefix.length>3)
      return res.status(400).json({error:'Prefixo inválido.'});
    if(owner&&owner.length<10)
      return res.status(400).json({error:'Número do dono inválido.'});
    if(!Number.isInteger(Number(b.auto_reply_cooldown_minutes))||
       Number(b.auto_reply_cooldown_minutes)<1||
       Number(b.auto_reply_cooldown_minutes)>43200)
      return res.status(400).json({error:'Intervalo da resposta automática inválido.'});
    if(command&&!/^[a-z0-9_-]{2,40}$/.test(command))
      return res.status(400).json({error:'Comando da resposta automática inválido.'});

    const values=[
      req.account.id,prefix,owner,
      arr(b.custom_functions),arr(b.custom_functions_gp),
      b.bot_pv_enabled!==false,b.bot_gp_enabled===true,
      String(b.pv_unknown_message||''),String(b.gp_unknown_message||''),
      Number(b.pv_owner_cooldown)||1,Number(b.pv_user_cooldown)||1,
      Number(b.gp_owner_cooldown)||1,Number(b.gp_user_cooldown)||1,
      b.gp_all_groups===true,arr(b.gp_selected_groups),
      b.auto_reply_enabled===true,String(b.auto_reply_message||''),
      mode,command,Number(b.auto_reply_cooldown_minutes)||60,
      arr(b.auto_reply_excluded_numbers)
    ];

    if(values.slice(9,13).some(v=>!Number.isInteger(v)||v<1||v>25))
      return res.status(400).json({error:'Cooldown inválido.'});

    const r=await db.query(`
      INSERT INTO bot_settings(
        user_id,prefix,owner_number,custom_functions,custom_functions_gp,
        bot_pv_enabled,bot_gp_enabled,pv_unknown_message,gp_unknown_message,
        pv_owner_cooldown,pv_user_cooldown,gp_owner_cooldown,gp_user_cooldown,
        gp_all_groups,gp_selected_groups,auto_reply_enabled,auto_reply_message,
        auto_reply_mode,auto_reply_command,auto_reply_cooldown_minutes,
        auto_reply_excluded_numbers,updated_at
      ) VALUES (
        $1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,$9,$10,$11,$12,$13,
        $14,$15::jsonb,$16,$17,$18,$19,$20,$21::jsonb,NOW()
      )
      ON CONFLICT(user_id) DO UPDATE SET
        prefix=EXCLUDED.prefix,
        owner_number=EXCLUDED.owner_number,
        custom_functions=EXCLUDED.custom_functions,
        custom_functions_gp=EXCLUDED.custom_functions_gp,
        bot_pv_enabled=EXCLUDED.bot_pv_enabled,
        bot_gp_enabled=EXCLUDED.bot_gp_enabled,
        pv_unknown_message=EXCLUDED.pv_unknown_message,
        gp_unknown_message=EXCLUDED.gp_unknown_message,
        pv_owner_cooldown=EXCLUDED.pv_owner_cooldown,
        pv_user_cooldown=EXCLUDED.pv_user_cooldown,
        gp_owner_cooldown=EXCLUDED.gp_owner_cooldown,
        gp_user_cooldown=EXCLUDED.gp_user_cooldown,
        gp_all_groups=EXCLUDED.gp_all_groups,
        gp_selected_groups=EXCLUDED.gp_selected_groups,
        auto_reply_enabled=EXCLUDED.auto_reply_enabled,
        auto_reply_message=EXCLUDED.auto_reply_message,
        auto_reply_mode=EXCLUDED.auto_reply_mode,
        auto_reply_command=EXCLUDED.auto_reply_command,
        auto_reply_cooldown_minutes=EXCLUDED.auto_reply_cooldown_minutes,
        auto_reply_excluded_numbers=EXCLUDED.auto_reply_excluded_numbers,
        updated_at=NOW()
      RETURNING updated_at
    `,values);

    res.json({success:true,updated_at:r.rows[0].updated_at});
  }catch(e){
    console.error('[SETTINGS PUT]',e);
    res.status(500).json({error:'Erro ao salvar configurações.'});
  }
});

app.get('/api/logs',authPanel,async(req,res)=>{
  try{
    const r=await db.query(`
      SELECT command,status,created_at
      FROM command_logs
      WHERE user_id=$1
      ORDER BY created_at DESC
      LIMIT 100
    `,[req.account.id]);
    res.json({success:true,logs:r.rows});
  }catch(e){
    console.error('[LOGS GET]',e);
    res.status(500).json({error:'Erro ao carregar logs.'});
  }
});

app.post('/api/register',limiter,async(req,res)=>{
  const username=String(req.body.username||'').trim().toLowerCase();
  const password=String(req.body.password||'');
  const confirm=String(req.body.confirmPassword||'');
  if(!/^[a-z0-9_]{3,20}$/.test(username))
    return res.status(400).json({error:'Usuário inválido.'});
  if(password.length<8||password.length>72)
    return res.status(400).json({error:'Senha deve ter entre 8 e 72 caracteres.'});
  if(password!==confirm)
    return res.status(400).json({error:'As senhas não coincidem.'});
  try {
    const ph=await bcrypt.hash(password,12);
    const r=await db.query(`
      INSERT INTO accounts(username,password_hash,role,status,
        zucker_valid_until,zucker_validity_type,
        zucker_validity_trial_granted_at,zucker_access_control_version)
      VALUES($1,$2,'user','active',NOW()+INTERVAL '24 hours',
        'trial',NOW(),1) RETURNING *
    `,[username,ph]);
    res.status(201).json({success:true,account:accountData(r.rows[0])});
  } catch(e) {
    if(e.code==='23505') return res.status(409).json({error:'Usuário já existe.'});
    console.error(e); res.status(500).json({error:'Erro no cadastro.'});
  }
});

app.post('/api/login',limiter,async(req,res)=>{
  const username=String(req.body.username||'').trim().toLowerCase();
  const password=String(req.body.password||'');
  try {
    const r=await db.query('SELECT * FROM accounts WHERE username=$1 LIMIT 1',[username]);
    if(!r.rowCount||!await bcrypt.compare(password,r.rows[0].password_hash))
      return res.status(401).json({error:'Usuário ou senha incorretos.'});
    const a=r.rows[0];
    if(a.status!=='active') return res.status(403).json({error:'Conta inativa.'});
    const token=crypto.randomBytes(32).toString('base64url');
    await db.query(`INSERT INTO account_sessions(user_id,token_hash,expires_at)
      VALUES($1,$2,NOW()+INTERVAL '30 days')`,[a.id,hash(token)]);
    res.json({success:true,access_token:token,token_type:'Bearer',account:accountData(a)});
  } catch(e) {
    console.error(e); res.status(500).json({error:'Erro no login.'});
  }
});

app.get('/api/me',authPanel,(req,res)=>res.json({
  success:true,account:accountData(req.account),...pairingAccess(req.account)
}));

app.post('/api/logout',auth,async(req,res)=>{
  try {
    await db.query('UPDATE account_sessions SET revoked_at=NOW() WHERE id=$1',[req.sessionId]);
    res.json({success:true});
  } catch(e) {
    console.error(e); res.status(500).json({error:'Erro ao sair.'});
  }
});


app.post('/api/agent/activation-start', async(req,res)=>{
  try {
    const activationCode=String(req.body?.activationCode||'').trim();
    if(!/^\d{6}$/.test(activationCode))
      return res.status(400).json({error:'O código precisa ter exatamente 6 números.'});

    const activationSecret=crypto.randomBytes(32).toString('hex');
    const codeHash=hash(activationCode);
    const secretHash=hash(activationSecret);

    const r=await db.query(`
      INSERT INTO agent_activations
        (activation_code_hash,activation_secret_hash,status,expires_at)
      VALUES ($1,$2,'pending',NOW()+INTERVAL '3 minutes')
      RETURNING id,expires_at
    `,[codeHash,secretHash]);

    res.json({
      success:true,
      requestId:r.rows[0].id,
      activationSecret,
      expiresAt:r.rows[0].expires_at
    });
  } catch(e) {
    console.error('[ACTIVATION START]',e);
    res.status(500).json({error:'Não foi possível iniciar a ativação.'});
  }
});


app.all('/api/agent/activation-claim',authPanel,async(req,res)=>{
  const userId=req.account.id;
  const access=pairingAccess(req.account);

  try {
    if(req.method==='GET') {
      if(req.query?.action==='releases') {
        const r=await db.query(`
          SELECT id,version,created_at,release_notes
          FROM bot_releases WHERE status='published'
          ORDER BY created_at DESC LIMIT 50
        `);
        return res.json({success:true,...access,releases:r.rows});
      }

      const r=await db.query(`
        SELECT id,status,last_seen,whatsapp_connected
        FROM devices
        WHERE user_id=$1 AND agent_token_hash IS NOT NULL
          AND status<>'unlinked'
        LIMIT 1
      `,[userId]);

      return res.json({
        ...access,linked:r.rowCount>0,device:r.rows[0]||null
      });
    }

    if(access.accessBlocked)
      return res.status(403).json({
        error:access.suspended?'Sua conta está suspensa.':
          access.validityExpired?'Sua validade expirou.':'Conta inativa.',
        ...access
      });

    if(req.method!=='POST')
      return res.status(405).json({error:'Método não permitido.'});

    const code=String(req.body?.activationCode||'').trim();
    if(!/^\d{6}$/.test(code))
      return res.status(400).json({error:'Digite os 6 números do código.'});

    const keyHash=hash(userId);
    const limitResult=await db.query(
      'SELECT check_agent_activation_attempt($1) AS result',
      [keyHash]
    );
    const limit=limitResult.rows[0].result;

    if(!limit.allowed)
      return res.status(429).json({
        error:`Você atingiu 5 tentativas. Aguarde ${Math.ceil((limit.retryAfterSeconds||300)/60)} minuto(s).`,
        retryAfterSeconds:limit.retryAfterSeconds||300
      });

    const client=await db.connect();
    try {
      await client.query('BEGIN');

      const found=await client.query(`
        SELECT id FROM agent_activations
        WHERE activation_code_hash=$1 AND status='pending'
          AND expires_at>NOW()
        FOR UPDATE
      `,[hash(code)]);

      if(!found.rowCount) {
        await client.query('ROLLBACK');
        return res.status(404).json({
          error:'Código inválido, expirado ou já utilizado.',
          attemptsLeft:limit.attemptsLeft
        });
      }

      const activationId=found.rows[0].id;
      const deviceId=crypto.randomUUID();
      const agentToken=crypto.randomBytes(32).toString('hex');

      await client.query(`
        UPDATE agent_activations
        SET status='claimed',user_id=$2,
            expires_at=NOW()+INTERVAL '5 minutes',updated_at=NOW()
        WHERE id=$1
      `,[activationId,userId]);

      await client.query(`
        INSERT INTO devices
          (id,user_id,device_name,status,agent_token_hash)
        VALUES ($1,$2,'Meu ZuckerBot','connecting',$3)
      `,[deviceId,userId,hash(agentToken)]);

      await client.query(`
        UPDATE agent_activations
        SET device_id=$2,agent_token=$3,updated_at=NOW()
        WHERE id=$1
      `,[activationId,deviceId,agentToken]);

      await client.query('COMMIT');

      return res.json({
        success:true,linked:true,deviceId,
        message:'Bot vinculado com sucesso!'
      });
    } catch(e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  } catch(e) {
    console.error('[ACTIVATION CLAIM]',e);
    return res.status(500).json({error:'Erro ao vincular dispositivo.'});
  }
});


app.post('/api/agent/activation-status',async(req,res)=>{
  try {
    const secret=String(req.body?.activationSecret||'').trim();
    if(!/^[a-f0-9]{64}$/i.test(secret))
      return res.status(400).json({error:'Segredo inválido.'});

    const r=await db.query(`
      SELECT id,device_id,agent_token
      FROM agent_activations
      WHERE activation_secret_hash=$1
        AND status='claimed'
        AND agent_token IS NOT NULL
        AND expires_at>NOW()
      LIMIT 1
    `,[hash(secret)]);

    if(!r.rowCount)
      return res.json({
        success:true,activated:false,
        message:'Aguardando vinculação pelo site.'
      });

    const activation=r.rows[0];
    if(!activation.device_id||!activation.agent_token)
      throw new Error('Dados da ativação incompletos.');

    const device=await db.query(`
      SELECT id FROM devices
      WHERE id=$1 AND agent_token_hash=$2
      LIMIT 1
    `,[activation.device_id,hash(activation.agent_token)]);

    if(!device.rowCount)
      return res.status(401).json({error:'Autorização do dispositivo inválida.'});

    return res.json({
      success:true,activated:true,
      deviceId:activation.device_id,
      agentToken:activation.agent_token
    });
  } catch(e) {
    console.error('[ACTIVATION STATUS]',e);
    return res.status(500).json({error:'Erro interno ao consultar ativação.'});
  }
});


app.post('/api/agent/activation-ack',async(req,res)=>{
  try {
    const secret=String(req.body?.activationSecret||'').trim();
    if(!/^[a-f0-9]{64}$/i.test(secret))
      return res.status(400).json({error:'Segredo inválido.'});

    const r=await db.query(`
      UPDATE agent_activations
      SET status='consumed',agent_token=NULL,updated_at=NOW()
      WHERE activation_secret_hash=$1
        AND status='claimed'
        AND agent_token IS NOT NULL
      RETURNING id
    `,[hash(secret)]);

    if(!r.rowCount)
      return res.status(404).json({
        error:'Ativação não encontrada ou já confirmada.'
      });

    return res.json({
      success:true,
      message:'Ativação confirmada com sucesso.'
    });
  } catch(e) {
    console.error('[ACTIVATION ACK]',e);
    return res.status(500).json({error:'Erro interno ao confirmar ativação.'});
  }
});


async function agentHeartbeat(req,res) {
  try {
    const deviceId=String(req.body?.deviceId||'');
    const token=String(req.headers.authorization||'').replace(/^Bearer\s+/i,'').trim();

    if(!/^[0-9a-f-]{36}$/i.test(deviceId)||!token)
      return res.status(401).json({error:'Dados de autenticação ausentes ou inválidos.'});

    const found=await db.query(`
      SELECT d.id,d.user_id,d.status,
        a.username AS account_username,
        a.status AS account_status,a.role,
        a.zucker_valid_until,a.zucker_suspended_until,
        a.zucker_suspension_reason,a.zucker_validity_type
      FROM devices d
      JOIN accounts a ON a.id=d.user_id
      WHERE d.id=$1 AND d.agent_token_hash=$2
      LIMIT 1
    `,[deviceId,hash(token)]);

    if(!found.rowCount)
      return res.status(401).json({error:'Dispositivo não autorizado.'});

    const device=found.rows[0];

    if(device.status==='unlink_pending')
      return res.json({success:true,unlinkPending:true});

    const updated=await db.query(`
      UPDATE devices
      SET status='online',
          last_seen=NOW(),
          whatsapp_connected=$2,
          updated_at=NOW()
      WHERE id=$1 AND status<>'unlink_pending'
      RETURNING id
    `,[deviceId,req.body?.whatsappConnected===true]);

    if(!updated.rowCount)
      return res.json({success:true,unlinkPending:true});

    const now=Date.now();
    const suspendedUntil=device.zucker_suspended_until;
    const validUntil=device.zucker_valid_until;
    const suspended=!!suspendedUntil && new Date(suspendedUntil).getTime()>now;
    const validityExpired=!!validUntil && new Date(validUntil).getTime()<=now;
    const validityType=device.zucker_validity_type==='trial'?'trial':(validUntil?'paid':'none');

    let accessPayload={
      accessBlocked:false,
      suspended:false,
      validityExpired:false,
      validityType,
      validityUntil:validUntil,
      remainingMs:validUntil?Math.max(0,new Date(validUntil).getTime()-now):0
    };

    if(device.account_status!=='active'||(device.role!=='admin'&&validityExpired)||suspended) {
      accessPayload={
        accessBlocked:true,
        ...(suspended?{
          suspended:true,
          reason:device.zucker_suspension_reason||'Motivo não informado.',
          suspendedUntil,
          remainingMs:Math.max(0,new Date(suspendedUntil).getTime()-now)
        }:{
          validityExpired:true,
          validityType,
          validityUntil:validUntil,
          remainingMs:0
        })
      };
      if(device.account_status!=='active')
        accessPayload.reason='Conta inativa.';
      return res.json({
        success:true,...accessPayload,
        accountUsername:device.account_username,
        savedMessages:0,
        message:'Agente bloqueado pelo controle de acesso da conta.'
      });
    }

    const incoming=Array.isArray(req.body?.messages)?req.body.messages.slice(0,20):[];
    let savedMessages=0;

    for(const m of incoming) {
      if(!m||typeof m.remoteJid!=='string'||!m.remoteJid||
         typeof m.messageId!=='string'||!m.messageId) continue;

      const saved=await db.query(`
        INSERT INTO whatsapp_messages
          (device_id,user_id,remote_jid,message_id,participant_jid,
           from_me,message_type,message_text,message_timestamp)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,CASE
          WHEN $9::text IS NULL OR $9::text = ''
            THEN EXTRACT(EPOCH FROM NOW())::bigint
          WHEN $9::text ~ '^[0-9]+$'
            THEN $9::text::bigint
          ELSE EXTRACT(EPOCH FROM $9::text::timestamptz)::bigint
        END)
        ON CONFLICT (device_id,message_id) DO NOTHING
        RETURNING id
      `,[
        device.id,device.user_id,
        m.remoteJid.slice(0,180),m.messageId.slice(0,180),
        typeof m.participantJid==='string'?m.participantJid.slice(0,180):null,
        Boolean(m.fromMe),
        typeof m.messageType==='string'?m.messageType.slice(0,80):'unknown',
        typeof m.messageText==='string'?m.messageText.slice(0,4000):'',
        m.messageTimestamp||null
      ]);
      savedMessages+=saved.rowCount;
    }

    return res.json({
      success:true,...accessPayload,
      accountUsername:device.account_username,
      savedMessages,
      message:'Comunicação recebida.'
    });
  } catch(e) {
    console.error('[HEARTBEAT]',e);
    return res.status(500).json({error:'Erro interno do servidor.'});
  }
}

app.post('/api/agent/heartbeat',agentHeartbeat);

app.post('/api/agent/update-report',async(req,res)=>{
  try {
    const deviceId=String(req.body?.deviceId||'');
    const version=String(req.body?.version||'');
    const status=String(req.body?.status||'');
    const message=String(req.body?.message||'').slice(0,1500);
    const token=String(req.headers.authorization||'').replace(/^Bearer\s+/i,'').trim();

    if(!/^[0-9a-f-]{36}$/i.test(deviceId)||!token)
      return res.status(400).json({error:'Identificação do agente inválida.'});
    if(!/^\d+\.\d+\.\d+$/.test(version))
      return res.status(400).json({error:'Versão inválida.'});
    if(!['success','failed'].includes(status))
      return res.status(400).json({error:'Estado de atualização inválido.'});

    const device=await db.query(`
      SELECT id,user_id FROM devices
      WHERE id=$1 AND agent_token_hash=$2 LIMIT 1
    `,[deviceId,hash(token)]);

    if(!device.rowCount)
      return res.status(401).json({error:'Agente não autorizado.'});

    await db.query(`
      INSERT INTO bot_update_events(user_id,device_id,version,status,message)
      VALUES($1,$2,$3,$4,$5)
    `,[device.rows[0].user_id,deviceId,version,status,message]);

    return res.json({success:true});
  } catch(e) {
    console.error('[UPDATE REPORT]',e);
    return res.status(500).json({error:'Erro ao registrar atualização.'});
  }
});



function pairingAccess(a) {
  const now=Date.now();
  const suspended=!!a.zucker_suspended_until &&
    new Date(a.zucker_suspended_until).getTime()>now;
  const expired=!!a.zucker_valid_until &&
    new Date(a.zucker_valid_until).getTime()<=now;
  const type=a.zucker_validity_type==='trial'?'trial':
    (a.zucker_valid_until?'paid':'none');

  if(a.status!=='active'||suspended||(a.role!=='admin'&&expired)) {
    return {
      accessBlocked:true,
      suspended,
      validityExpired:expired,
      reason:suspended?(a.zucker_suspension_reason||'Motivo não informado.'):
        (a.status!=='active'?'Conta inativa.':undefined),
      suspendedUntil:a.zucker_suspended_until||null,
      validityType:type,
      validityUntil:a.zucker_valid_until||null,
      remainingMs:0
    };
  }

  return {
    accessBlocked:false,
    suspended:false,
    validityExpired:false,
    validityType:type,
    validityUntil:a.zucker_valid_until||null,
    remainingMs:a.zucker_valid_until?
      Math.max(0,new Date(a.zucker_valid_until).getTime()-now):0
  };
}

app.all('/api/whatsapp/request-code',auth,async(req,res)=>{
  try {
    const access=pairingAccess(req.account);
    if(access.accessBlocked)
      return res.status(403).json({
        error:access.suspended?'Sua conta está suspensa.':
          access.validityExpired?'Sua validade expirou.':'Conta inativa.',
        ...access
      });

    if(req.method==='GET') {
      const requestId=String(req.query?.requestId||'');
      if(!requestId)
        return res.status(400).json({error:'ID da solicitação ausente.'});

      const r=await db.query(`
        SELECT status,pairing_code,expires_at
        FROM whatsapp_pairing
        WHERE id=$1 AND user_id=$2 LIMIT 1
      `,[requestId,req.account.id]);

      if(!r.rowCount)
        return res.status(404).json({error:'Solicitação não encontrada.'});

      return res.json({
        success:true,
        status:r.rows[0].status,
        pairingCode:r.rows[0].pairing_code,
        expiresAt:r.rows[0].expires_at
      });
    }

    if(req.method!=='POST')
      return res.status(405).json({error:'Método não permitido.'});

    const phone=String(req.body?.phone||'').replace(/\D/g,'');
    if(!/^\d{12,13}$/.test(phone))
      return res.status(400).json({
        error:'Número inválido. Use DDI + DDD + número.'
      });

    const devices=await db.query(`
      SELECT id,status,last_seen
      FROM devices
      WHERE user_id=$1
        AND agent_token_hash IS NOT NULL
        AND status<>'unlink_pending'
      ORDER BY created_at DESC
    `,[req.account.id]);

    if(!devices.rowCount)
      return res.status(409).json({
        error:'Você precisa vincular um agente primeiro.'
      });

    if(devices.rowCount>1)
      return res.status(409).json({
        error:'Mais de um agente encontrado. Entre em contato com o suporte.'
      });

    const device=devices.rows[0];
    const online=device.status==='online'&&device.last_seen&&
      Date.now()-new Date(device.last_seen).getTime()<90000;

    if(!online)
      return res.status(409).json({
        error:'Seu agente está offline. Inicie o ZuckerBots Agent.'
      });

    const created=await db.query(`
      INSERT INTO whatsapp_pairing
        (user_id,device_id,phone_number,status,expires_at)
      VALUES($1,$2,$3,'pending',NOW()+INTERVAL '5 minutes')
      RETURNING id
    `,[req.account.id,device.id,phone]);

    return res.json({
      success:true,
      requestId:created.rows[0].id,
      message:'Solicitação enviada ao agente.'
    });
  } catch(e) {
    console.error('[PAIRING REQUEST]',e);
    return res.status(500).json({
      error:'Erro interno ao solicitar conexão.'
    });
  }
});

app.post('/api/agent/pairing-poll',async(req,res)=>{
  try {
    const deviceId=String(req.body?.deviceId||'');
    const token=String(req.headers.authorization||'')
      .replace(/^Bearer\s+/i,'').trim();

    if(!deviceId||!token)
      return res.status(400).json({error:'Dados obrigatórios ausentes.'});

    const found=await db.query(`
      SELECT d.id,d.user_id,d.status AS device_status,
        a.status,a.role,a.zucker_valid_until,
        a.zucker_suspended_until,a.zucker_suspension_reason,
        a.zucker_validity_type
      FROM devices d JOIN accounts a ON a.id=d.user_id
      WHERE d.id=$1 AND d.agent_token_hash=$2 LIMIT 1
    `,[deviceId,hash(token)]);

    if(!found.rowCount)
      return res.status(401).json({error:'Agente não autorizado.'});

    const device=found.rows[0];
    const access=pairingAccess(device);

    if(access.accessBlocked)
      return res.json({success:true,hasRequest:false,...access});

    if(['unlink_pending','offline'].includes(device.device_status))
      return res.status(409).json({error:'Dispositivo indisponível.'});

    const client=await db.connect();
    try {
      await client.query('BEGIN');
      const pending=await client.query(`
        SELECT id,phone_number,expires_at
        FROM whatsapp_pairing
        WHERE device_id=$1 AND user_id=$2
          AND status='pending' AND expires_at>NOW()
        ORDER BY created_at ASC
        LIMIT 1 FOR UPDATE SKIP LOCKED
      `,[deviceId,device.user_id]);

      if(!pending.rowCount) {
        await client.query('COMMIT');
        return res.json({success:true,hasRequest:false});
      }

      const pairing=pending.rows[0];
      const updated=await client.query(`
        UPDATE whatsapp_pairing SET status='processing'
        WHERE id=$1 AND status='pending'
        RETURNING id
      `,[pairing.id]);

      await client.query('COMMIT');

      if(!updated.rowCount)
        return res.json({success:true,hasRequest:false});

      return res.json({
        success:true,hasRequest:true,
        requestId:pairing.id,
        phone:pairing.phone_number,
        expiresAt:pairing.expires_at
      });
    } catch(e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  } catch(e) {
    console.error('[PAIRING POLL]',e);
    return res.status(500).json({
      error:'Erro ao consultar solicitações de conexão.'
    });
  }
});

app.post('/api/agent/pairing-result',async(req,res)=>{
  try {
    const deviceId=String(req.body?.deviceId||'');
    const requestId=String(req.body?.requestId||'');
    const pairingCode=String(req.body?.pairingCode||'');
    const token=String(req.headers.authorization||'')
      .replace(/^Bearer\s+/i,'').trim();

    if(!deviceId||!requestId||!token||!pairingCode)
      return res.status(400).json({error:'Dados obrigatórios ausentes.'});

    if(!/^[A-Z0-9]{4}-?[A-Z0-9]{4}$/i.test(pairingCode))
      return res.status(400).json({error:'Código de pareamento inválido.'});

    const found=await db.query(`
      SELECT d.id,d.user_id,d.status AS device_status,
        a.status,a.role,a.zucker_valid_until,
        a.zucker_suspended_until,a.zucker_suspension_reason,
        a.zucker_validity_type
      FROM devices d JOIN accounts a ON a.id=d.user_id
      WHERE d.id=$1 AND d.agent_token_hash=$2 LIMIT 1
    `,[deviceId,hash(token)]);

    if(!found.rowCount||found.rows[0].device_status==='unlink_pending')
      return res.status(401).json({error:'Agente não autorizado.'});

    const device=found.rows[0];
    const access=pairingAccess(device);

    if(access.accessBlocked)
      return res.status(403).json({
        error:'Acesso do agente bloqueado.',...access
      });

    const updated=await db.query(`
      UPDATE whatsapp_pairing
      SET pairing_code=$1,status='generated'
      WHERE id=$2 AND device_id=$3 AND user_id=$4
        AND status='processing' AND expires_at>NOW()
      RETURNING id
    `,[pairingCode,requestId,deviceId,device.user_id]);

    if(!updated.rowCount)
      return res.status(409).json({
        error:'Solicitação expirada ou não encontrada.'
      });

    return res.json({
      success:true,message:'Código enviado ao site.'
    });
  } catch(e) {
    console.error('[PAIRING RESULT]',e);
    return res.status(500).json({
      error:'Erro ao salvar código de pareamento.'
    });
  }
});



async function agentDevice(req,res) {
  const id=String(req.body?.deviceId||'');
  const token=String(req.headers.authorization||'').replace(/^Bearer\s+/i,'').trim();
  if(!/^[0-9a-f-]{36}$/i.test(id)||!token) {
    res.status(400).json({error:'Dados do agente inválidos.'}); return null;
  }
  const r=await db.query(`SELECT d.*,a.status AS account_status,a.role,
    a.zucker_valid_until,a.zucker_validity_type,a.zucker_suspended_until
    FROM devices d JOIN accounts a ON a.id=d.user_id
    WHERE d.id=$1 AND d.agent_token_hash=$2 LIMIT 1`,[id,hash(token)]);
  if(!r.rowCount) { res.status(401).json({error:'Agente não autorizado.'}); return null; }
  return r.rows[0];
}

function agentAccess(a) {
  const now=Date.now();
  const suspended=!!a.zucker_suspended_until && new Date(a.zucker_suspended_until).getTime()>now;
  const expired=!!a.zucker_valid_until && new Date(a.zucker_valid_until).getTime()<=now;
  const blocked=a.account_status!=='active'||suspended||(a.role!=='admin'&&(!a.zucker_valid_until||expired));
  return {
    accessBlocked:blocked,suspended,validityExpired:expired,
    validityType:a.zucker_validity_type||'none',
    validityUntil:a.zucker_valid_until||null,
    remainingMs:a.zucker_valid_until?Math.max(0,new Date(a.zucker_valid_until).getTime()-now):0
  };
}

app.post('/api/agent/command-poll',async(req,res)=>{
  try {
    const d=await agentDevice(req,res); if(!d)return;
    const action=String(req.body?.action||'');
    if(action==='check-update') {
      const currentVersion=String(req.body.currentVersion||'0.0.0').trim();
      const parseVersion=v=>{
        const m=String(v).match(/^v?(\d+)\.(\d+)\.(\d+)(?:[-+]([\w.-]+))?$/);
        return m?[Number(m[1]),Number(m[2]),Number(m[3])]:null;
      };
      const current=parseVersion(currentVersion);
      if(!current)return res.status(400).json({error:'Versão atual inválida.'});
      const r=await db.query(`SELECT id,version,storage_path,sha256,package_size,release_notes FROM bot_releases WHERE status='published' ORDER BY created_at DESC LIMIT 50`);
      const releases=r.rows.filter(x=>parseVersion(x.version));
      releases.sort((a,b)=>{
        const x=parseVersion(a.version),y=parseVersion(b.version);
        for(let i=0;i<3;i++)if(x[i]!==y[i])return y[i]-x[i];
        return 0;
      });
      const release=releases.find(x=>{
        const v=parseVersion(x.version);
        for(let i=0;i<3;i++){if(v[i]!==current[i])return v[i]>current[i];}
        return false;
      });
      if(!release)return res.json({success:true,updateAvailable:false});

      if(!release.storage_path||!release.sha256||!release.package_size)
        return res.status(500).json({error:'Dados do pacote incompletos.'});

      const storagePath=String(release.storage_path).replace(/^\/+/, '');
      let downloadUrl;

      if(/^releases\/\d+\.\d+\.\d+\/[a-f0-9-]{36}\.zip$/i.test(storagePath)) {
        const secret=String(process.env.ADMIN_SESSION_SECRET||'');
        if(secret.length<32)
          return res.status(503).json({error:'Chave de download não configurada.'});

        const payload=Buffer.from(JSON.stringify({
          version:String(release.version),
          storagePath,
          sha256:String(release.sha256).toLowerCase(),
          packageSize:Number(release.package_size),
          exp:Date.now()+5*60*1000
        })).toString('base64url');

        const signature=crypto.createHmac('sha256',secret).update(payload).digest('base64url');
        downloadUrl='https://zuckerbotadm.duckdns.org:28443/api/admin?action=download_release&token='+encodeURIComponent(payload+'.'+signature);
      } else {
        return res.status(503).json({
          error:'Pacote não disponível no armazenamento local.'
        });
      }

      return res.json({
        success:true,
        updateAvailable:true,
        version:release.version,
        downloadUrl,
        sha256:release.sha256,
        packageSize:Number(release.package_size),
        releaseNotes:release.release_notes||''
      });
    }
    if(action==='log') {
      const command=String(req.body.command||'').trim().toLowerCase();
      const status=String(req.body.status||'');
      if(!/^(?:(?:pv|gp):)?[a-z0-9_-]{1,40}$/.test(command)||!['executed','failed'].includes(status))
        return res.status(400).json({error:'Dados do log inválidos.'});
      await db.query('INSERT INTO command_logs(user_id,device_id,command,status) VALUES($1,$2,$3,$4)',
        [d.user_id,d.id,command,status]);
      return res.json({success:true});
    }
    if(action==='divulgacao-log') {
      const runId=String(req.body.runId||''), section=String(req.body.sectionId||'').trim().slice(0,40);
      const started=Date.parse(req.body.startedAt||''), ended=req.body.endedAt?Date.parse(req.body.endedAt):null;
      const status=String(req.body.status||''), sent=Number(req.body.sentCount??0), failed=Number(req.body.failedCount??0);
      if(!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(runId)||!section||
        !['running','success','error'].includes(status)||!Number.isFinite(started)||
        (status!=='running'&&ended===null)||(ended!==null&&(!Number.isFinite(ended)||ended<started))||
        !Number.isSafeInteger(sent)||sent<0||sent>100000||!Number.isSafeInteger(failed)||failed<0||failed>100000)
        return res.status(400).json({error:'Dados do log de divulgação inválidos.'});
      await db.query(`INSERT INTO divulgacao_logs
        (user_id,device_id,run_id,section_id,started_at,ended_at,status,sent_count,failed_count,error_reason)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        ON CONFLICT(device_id,run_id) WHERE run_id IS NOT NULL
        DO UPDATE SET section_id=EXCLUDED.section_id,started_at=EXCLUDED.started_at,
        ended_at=EXCLUDED.ended_at,status=EXCLUDED.status,sent_count=EXCLUDED.sent_count,
        failed_count=EXCLUDED.failed_count,error_reason=EXCLUDED.error_reason`,
        [d.user_id,d.id,runId,section,new Date(started),ended===null?null:new Date(ended),status,sent,failed,String(req.body.errorReason||'').slice(0,3000)||null]);
      return res.json({success:true});
    }
    const access=agentAccess(d);
    if(access.accessBlocked) return res.json({success:true,...access,hasCommand:false,commands:[],settingsSync:null});

    const sr=await db.query(`SELECT * FROM bot_settings WHERE user_id=$1 LIMIT 1`,[d.user_id]);
    const saved=sr.rows[0]||{};
    const validPrefix=typeof saved.prefix==='string'&&saved.prefix.length>0&&saved.prefix.length<=3&&!/\s/.test(saved.prefix);
    const settingsSync=saved.updated_at?{
      revision:saved.updated_at,
      customFunctions:Array.isArray(saved.custom_functions)?saved.custom_functions:[],
      customFunctionsGP:Array.isArray(saved.custom_functions_gp)?saved.custom_functions_gp:[],
      botPvEnabled:saved.bot_pv_enabled!==false,botGpEnabled:saved.bot_gp_enabled===true,
      pvUnknownMessage:saved.pv_unknown_message||'',gpUnknownMessage:saved.gp_unknown_message||'',
      pvOwnerCooldown:saved.pv_owner_cooldown??1,pvUserCooldown:saved.pv_user_cooldown??1,
      gpOwnerCooldown:saved.gp_owner_cooldown??1,gpUserCooldown:saved.gp_user_cooldown??1,
      gpAllGroups:saved.gp_all_groups!==false,
      gpSelectedGroups:Array.isArray(saved.gp_selected_groups)?saved.gp_selected_groups:[],
      autoReplyEnabled:saved.auto_reply_enabled===true,autoReplyMessage:String(saved.auto_reply_message||''),
      autoReplyMode:saved.auto_reply_mode==='command'?'command':'manual',
      autoReplyCommand:String(saved.auto_reply_command||''),
      autoReplyCooldownMinutes:saved.auto_reply_cooldown_minutes??60,
      autoReplyExcludedNumbers:Array.isArray(saved.auto_reply_excluded_numbers)?saved.auto_reply_excluded_numbers:[],
      divulgacaoEnabled:saved.divulgacao_enabled===true,
      divulgacaoConfig:saved.divulgacao_config&&typeof saved.divulgacao_config==='object'?saved.divulgacao_config:{sections:[]},
      divulgacaoCommands:Array.isArray(saved.divulgacao_commands)?saved.divulgacao_commands:[],
      divulgacaoUpdatedAt:saved.divulgacao_updated_at||null
    }:null;
    const cr=await db.query(`SELECT id,command FROM agent_commands
      WHERE device_id=$1 AND user_id=$2 AND status='pending'
      ORDER BY created_at ASC LIMIT 1`,[d.id,d.user_id]);
    res.json({success:true,...access,hasCommand:!!cr.rowCount,
      ...(cr.rowCount?{commandId:cr.rows[0].id,command:cr.rows[0].command}:{}),
      prefix:validPrefix?saved.prefix:'#',ownerNumber:saved.owner_number||null,settingsSync});
  } catch(e) { console.error('Command poll error:',e); res.status(500).json({error:'Erro ao consultar comandos.'}); }
});

app.post('/api/agent/command-complete',async(req,res)=>{
  try {
    const d=await agentDevice(req,res);
    if(!d)return;

    const action=String(req.body?.action||'');

    if(action==='settings-sync') {
      const revision=String(req.body?.revision||'');
      if(!revision)return res.status(400).json({error:'Revisão ausente.'});
      const r=await db.query(`SELECT 1 FROM bot_settings WHERE user_id=$1
        AND date_trunc('milliseconds',updated_at)=date_trunc('milliseconds',$2::timestamptz) LIMIT 1`,
        [d.user_id,revision]);
      return res.json({success:true,settingsSynced:!!r.rowCount,retry:!r.rowCount});
    }

    if(action==='groups-sync') {
      if(!Array.isArray(req.body?.groups)||req.body.groups.length>1000)
        return res.status(400).json({error:'Lista de grupos inválida.'});
      const seen=new Set(),groups=[];
      for(const g of req.body.groups) {
        const id=String(g?.id||'').trim(),subject=String(g?.subject||'').trim();
        if(!id.endsWith('@g.us')||id.length>150||seen.has(id))continue;
        seen.add(id);
        groups.push({id,subject:subject.slice(0,200)||'Grupo sem nome'});
      }
      await db.query('UPDATE bot_settings SET available_groups=$1::jsonb,updated_at=NOW() WHERE user_id=$2',
        [JSON.stringify(groups),d.user_id]);
      return res.json({success:true,groupsSynced:true,total:groups.length});
    }

    const commandId=String(req.body?.commandId||'');
    if(!/^[0-9a-f-]{36}$/i.test(commandId))
      return res.status(400).json({error:'ID do comando inválido.'});

    const c=await db.connect();
    try {
      await c.query('BEGIN');

      const q=await c.query(`SELECT id FROM agent_commands
        WHERE id=$1 AND device_id=$2 AND user_id=$3
        AND command='unlink' FOR UPDATE`,
        [commandId,d.id,d.user_id]);

      if(!q.rowCount) {
        await c.query('ROLLBACK');
        return res.status(404).json({error:'Comando de desvinculação não encontrado.'});
      }

      await c.query('DELETE FROM bot_sessions WHERE device_id=$1',[d.id]);
      await c.query('DELETE FROM whatsapp_pairing WHERE user_id=$1 AND device_id=$2',[d.user_id,d.id]);
      await c.query('DELETE FROM agent_activations WHERE user_id=$1 AND device_id=$2',[d.user_id,d.id]);

      await c.query(`UPDATE agent_commands SET status='completed',completed_at=NOW()
        WHERE id=$1 AND device_id=$2`,[commandId,d.id]);

      await c.query('DELETE FROM agent_commands WHERE device_id=$1 AND user_id=$2',[d.id,d.user_id]);
      await c.query('DELETE FROM devices WHERE id=$1 AND user_id=$2',[d.id,d.user_id]);

      await c.query('COMMIT');
      return res.json({success:true,unlinked:true,message:'Registros do dispositivo apagados.'});
    } catch(e) {
      await c.query('ROLLBACK');
      throw e;
    } finally {
      c.release();
    }
  } catch(e) {
    console.error('Command complete error:',e);
    res.status(500).json({error:'Erro ao concluir operação.'});
  }
});

app.post('/api/agent/unlink-request',auth,async(req,res)=>{
  const deviceId=String(req.body?.deviceId||'');
  if(!/^[0-9a-f-]{36}$/i.test(deviceId))return res.status(400).json({error:'Dispositivo inválido.'});
  const c=await db.connect();
  try {
    await c.query('BEGIN');
    const q=await c.query('SELECT id,status FROM devices WHERE id=$1 AND user_id=$2 FOR UPDATE',
      [deviceId,req.account.id]);
    if(!q.rowCount){await c.query('ROLLBACK');return res.status(404).json({error:'Dispositivo não encontrado.'});}
    if(q.rows[0].status==='unlink_pending'){await c.query('ROLLBACK');return res.status(409).json({error:'Já existe uma desvinculação pendente.'});}
    await c.query("UPDATE devices SET status='unlink_pending',updated_at=NOW() WHERE id=$1",[deviceId]);
    await c.query(`INSERT INTO agent_commands(user_id,device_id,command,status)
      VALUES($1,$2,'unlink','pending')`,[req.account.id,deviceId]);
    await c.query('COMMIT');
    res.json({success:true,message:'Pedido enviado. Aguardando o agente.'});
  } catch(e) { await c.query('ROLLBACK'); console.error('Unlink request error:',e); res.status(500).json({error:'Erro ao solicitar desvinculação.'}); }
  finally { c.release(); }
});


// Limpeza automática de logs após 24 horas
const limparLogsExpirados = async () => {
  try {
    const divulgacao = await db.query(
      "DELETE FROM divulgacao_logs WHERE created_at <= NOW() - INTERVAL '24 hours'"
    );
    const comandos = await db.query(
      "DELETE FROM command_logs WHERE created_at <= NOW() - INTERVAL '24 hours'"
    );
    if (divulgacao.rowCount || comandos.rowCount) {
      console.log(`[LOGS] Limpeza: ${divulgacao.rowCount} divulgações e ${comandos.rowCount} comandos removidos.`);
    }
  } catch (e) {
    console.error('[LOGS CLEANUP]', e);
  }
};

limparLogsExpirados();
setInterval(limparLogsExpirados, 60 * 1000);


app.get('/api/divulgacao-settings',authPanel,async(req,res)=>{
  try{
    const r=await db.query(
      `SELECT prefix,divulgacao_enabled,divulgacao_config,divulgacao_commands,available_groups
       FROM bot_settings WHERE user_id=$1 LIMIT 1`,
      [req.account.id]
    );
    res.json({success:true,settings:r.rows[0]||null});
  }catch(e){
    console.error('[DIVULGACAO SETTINGS GET]',e);
    res.status(500).json({error:'Erro ao carregar configurações.'});
  }
});

app.put('/api/divulgacao-settings',authPanel,async(req,res)=>{
  try{
    const b=req.body||{};
    const config=b.divulgacao_config&&typeof b.divulgacao_config==='object'?b.divulgacao_config:{sections:[]};
    const commands=Array.isArray(b.divulgacao_commands)?b.divulgacao_commands:[];
    const r=await db.query(
      `INSERT INTO bot_settings
       (user_id,divulgacao_enabled,divulgacao_config,divulgacao_commands,divulgacao_updated_at,updated_at)
       VALUES ($1,$2,$3::jsonb,$4::jsonb,NOW(),NOW())
       ON CONFLICT (user_id) DO UPDATE SET
         divulgacao_enabled=EXCLUDED.divulgacao_enabled,
         divulgacao_config=EXCLUDED.divulgacao_config,
         divulgacao_commands=EXCLUDED.divulgacao_commands,
         divulgacao_updated_at=NOW(),
         updated_at=NOW()
       RETURNING updated_at`,
      [req.account.id,b.divulgacao_enabled===true,JSON.stringify(config),JSON.stringify(commands)]
    );
    res.json({success:true,updated_at:r.rows[0].updated_at});
  }catch(e){
    console.error('[DIVULGACAO SETTINGS PUT]',e);
    res.status(500).json({error:'Erro ao salvar configurações.'});
  }
});

app.get('/api/divulgacao-logs',authPanel,async(req,res)=>{
  try{
    const r=await db.query(
      `SELECT id,section_id,started_at,ended_at,status,sent_count,failed_count,error_reason,created_at
       FROM divulgacao_logs
       WHERE user_id=$1 AND created_at>NOW()-INTERVAL '24 hours'
       ORDER BY created_at DESC`,
      [req.account.id]
    );
    res.json({success:true,logs:r.rows});
  }catch(e){
    console.error('[DIVULGACAO LOGS GET]',e);
    res.status(500).json({error:'Erro ao carregar histórico.'});
  }
});


app.get('/api/wallet/terms/status',authPanel,async(req,res)=>{
  try{
    const r=await db.query(
      `SELECT terms_version,accepted_at
       FROM wallet_terms_acceptances
       WHERE user_id=$1
       ORDER BY accepted_at DESC`,
      [req.account.id]
    );
    res.json({
      success:true,
      acceptances:r.rows,
      accepted:r.rows.some(x=>x.terms_version==='1.0')
    });
  }catch(e){
    console.error('[WALLET TERMS STATUS]',e);
    res.status(500).json({error:'Erro ao consultar aceite dos termos.'});
  }
});

app.post('/api/wallet/terms/accept',authPanel,async(req,res)=>{
  try{
    const version=String(req.body?.version||'');
    if(version!=='1.0')
      return res.status(400).json({success:false,error:'Versão dos termos inválida.'});

    await db.query(
      `INSERT INTO wallet_terms_acceptances
       (user_id,terms_version,ip_address,user_agent)
       VALUES($1,$2,$3,$4)
       ON CONFLICT(user_id,terms_version) DO NOTHING`,
      [
        req.account.id,
        version,
        req.ip || null,
        String(req.headers['user-agent']||'').slice(0,1000) || null
      ]
    );

    await db.query(
      `INSERT INTO wallet_resellers (user_id,terms_version)
       VALUES($1,$2)
       ON CONFLICT(user_id) DO UPDATE
       SET terms_version=EXCLUDED.terms_version,updated_at=NOW()`,
      [req.account.id,version]
    );

    res.json({success:true,accepted:true,version});
  }catch(e){
    console.error('[WALLET TERMS ACCEPT]',e);
    res.status(500).json({success:false,error:'Não foi possível registrar o aceite.'});
  }
});


app.get('/api/wallet/pix',authPanel,async(req,res)=>{
  try{
    const accepted=await db.query(
      `SELECT 1 FROM wallet_terms_acceptances
       WHERE user_id=$1 AND terms_version='1.0'`,
      [req.account.id]
    );
    if(!accepted.rowCount)
      return res.status(403).json({success:false,error:'Aceite os termos primeiro.'});

    const r=await db.query(
      `SELECT pix_holder,pix_key_last4,pix_updated_at
       FROM wallet_resellers WHERE user_id=$1 LIMIT 1`,
      [req.account.id]
    );
    const row=r.rows[0];
    res.json({
      success:true,
      registered:!!(row && row.pix_key_last4),
      holder:row?.pix_holder||null,
      pixKeyMasked:row?.pix_key_last4 ? '****'+row.pix_key_last4 : null,
      updatedAt:row?.pix_updated_at||null
    });
  }catch(e){
    console.error('[WALLET PIX GET]',e);
    res.status(500).json({success:false,error:'Erro ao consultar dados Pix.'});
  }
});

app.post('/api/wallet/pix',authPanel,async(req,res)=>{
  try{
    const accepted=await db.query(
      `SELECT 1 FROM wallet_terms_acceptances
       WHERE user_id=$1 AND terms_version='1.0'`,
      [req.account.id]
    );
    if(!accepted.rowCount)
      return res.status(403).json({success:false,error:'Aceite os termos primeiro.'});

    const holder=String(req.body?.holder||'').trim();
    const pixKey=String(req.body?.pixKey||'').trim();
    const confirm=String(req.body?.confirmPixKey||'').trim();

    if(holder.length<2 || holder.length>120)
      return res.status(400).json({success:false,error:'Informe o nome completo do titular.'});
    if(!pixKey || pixKey.length>200)
      return res.status(400).json({success:false,error:'Chave Pix invalida.'});
    if(pixKey!==confirm)
      return res.status(400).json({success:false,error:'As chaves Pix nao conferem.'});

    const secret=process.env.WALLET_PIX_ENCRYPTION_KEY||'';
    if(!/^[a-fA-F0-9]{64}$/.test(secret))
      return res.status(503).json({success:false,error:'Criptografia Pix nao configurada corretamente.'});

    const iv=crypto.randomBytes(12);
    const cipher=crypto.createCipheriv('aes-256-gcm',Buffer.from(secret,'hex'),iv);
    const encrypted=Buffer.concat([cipher.update(pixKey,'utf8'),cipher.final()]);
    const tag=cipher.getAuthTag();

    await db.query(
      `INSERT INTO wallet_resellers
       (user_id,terms_version,pix_holder,pix_key_ciphertext,pix_key_iv,pix_key_tag,pix_key_last4,pix_updated_at)
       VALUES($1,'1.0',$2,$3,$4,$5,$6,NOW())
       ON CONFLICT(user_id) DO UPDATE SET
       pix_holder=EXCLUDED.pix_holder,
       pix_key_ciphertext=EXCLUDED.pix_key_ciphertext,
       pix_key_iv=EXCLUDED.pix_key_iv,
       pix_key_tag=EXCLUDED.pix_key_tag,
       pix_key_last4=EXCLUDED.pix_key_last4,
       pix_updated_at=NOW(),
       updated_at=NOW()`,
      [req.account.id,holder,encrypted.toString('base64'),iv.toString('base64'),tag.toString('base64'),pixKey.slice(-4)]
    );

    res.json({success:true,message:'Dados Pix salvos com seguranca.',holder,pixKeyMasked:'****'+pixKey.slice(-4)});
  }catch(e){
    console.error('[WALLET PIX SAVE]',e);
    res.status(500).json({success:false,error:'Nao foi possivel salvar os dados Pix.'});
  }
});


app.get('/api/wallet/settings',authPanel,async(req,res)=>{
  try{
    const accepted=await db.query(
      `SELECT 1 FROM wallet_terms_acceptances WHERE user_id=$1 AND terms_version='1.0'`,
      [req.account.id]
    );
    if(!accepted.rowCount) return res.status(403).json({success:false,error:'Aceite os termos primeiro.'});

    const r=await db.query(
      `SELECT wallet_cmd_save_product,wallet_cmd_generate_charge,wallet_cmd_save_credentials,wallet_cmd_list_products
       FROM wallet_resellers WHERE user_id=$1 LIMIT 1`,
      [req.account.id]
    );
    const row=r.rows[0]||{};
    res.json({success:true,settings:{
      wallet_cmd_save_product:row.wallet_cmd_save_product||'',
      wallet_cmd_generate_charge:row.wallet_cmd_generate_charge||'',
      wallet_cmd_save_credentials:row.wallet_cmd_save_credentials||'',
      wallet_cmd_list_products:row.wallet_cmd_list_products||''
    }});
  }catch(e){
    console.error('[WALLET SETTINGS GET]',e);
    res.status(500).json({success:false,error:'Erro ao consultar configuracoes.'});
  }
});

app.post('/api/wallet/settings',authPanel,async(req,res)=>{
  try{
    const accepted=await db.query(
      `SELECT 1 FROM wallet_terms_acceptances WHERE user_id=$1 AND terms_version='1.0'`,
      [req.account.id]
    );
    if(!accepted.rowCount) return res.status(403).json({success:false,error:'Aceite os termos primeiro.'});

    const allowed={
      wallet_cmd_save_product:'wallet_cmd_save_product',
      wallet_cmd_generate_charge:'wallet_cmd_generate_charge',
      wallet_cmd_save_credentials:'wallet_cmd_save_credentials',
      wallet_cmd_list_products:'wallet_cmd_list_products'
    };
    const key=String(req.body?.key||'');
    const value=String(req.body?.value||'').trim().replace(/^\/+/,'');
    const column=allowed[key];
    if(!column) return res.status(400).json({success:false,error:'Configuracao invalida.'});
    if(!value || value.length>40) return res.status(400).json({success:false,error:'Informe um comando valido (ate 40 caracteres).'});

    await db.query(
      `INSERT INTO wallet_resellers (user_id,terms_version,${column})
       VALUES($1,'1.0',$2)
       ON CONFLICT(user_id) DO UPDATE SET ${column}=EXCLUDED.${column},updated_at=NOW()`,
      [req.account.id,value]
    );
    res.json({success:true,key,value,message:'Comando salvo na sua conta.'});
  }catch(e){
    console.error('[WALLET SETTINGS SAVE]',e);
    res.status(500).json({success:false,error:'Nao foi possivel salvar o comando.'});
  }
});


app.get('/api/wallet/products',authPanel,async(req,res)=>{
  try{
    const accepted=await db.query(
      "SELECT 1 FROM wallet_terms_acceptances WHERE user_id=$1 AND terms_version='1.0'",
      [req.account.id]
    );
    if(!accepted.rowCount) return res.status(403).json({success:false,error:'Aceite os termos primeiro.'});

    const reseller=await db.query(
      "SELECT id FROM wallet_resellers WHERE user_id=$1 LIMIT 1",
      [req.account.id]
    );
    if(!reseller.rowCount) return res.status(404).json({success:false,error:'Carteira de revendedor nao encontrada.'});

    const result=await db.query(
      "SELECT slot,product_id,price,description FROM wallet_products WHERE reseller_id=$1 AND active=true ORDER BY slot",
      [reseller.rows[0].id]
    );
    const products=Array.from({length:5},(_,i)=>{
      const item=result.rows.find(row=>Number(row.slot)===i+1);
      return item
        ? {slot:i+1,occupied:true,productId:item.product_id,price:Number(item.price).toFixed(2),description:item.description||''}
        : {slot:i+1,occupied:false};
    });
    res.json({success:true,products});
  }catch(e){
    console.error('[WALLET PRODUCTS GET]',e);
    res.status(500).json({success:false,error:'Nao foi possivel consultar os produtos.'});
  }
});

app.post('/api/wallet/products',authPanel,async(req,res)=>{
  const productId=String(req.body?.productId||'').trim();
  const rawPrice=String(req.body?.price??'').trim().replace(',','.');
  const description=String(req.body?.description||'').trim().slice(0,200);

  if(!/^\d{1,32}$/.test(productId))
    return res.status(400).json({success:false,error:'O ID do produto deve conter somente numeros.'});
  if(!/^\d{1,10}(?:\.\d{1,2})?$/.test(rawPrice)||Number(rawPrice)<=0||Number(rawPrice)>9999999999.99)
    return res.status(400).json({success:false,error:'Informe um valor valido, com ate duas casas decimais.'});

  const price=Number(rawPrice).toFixed(2);
  let client;
  try{
    const accepted=await db.query(
      "SELECT 1 FROM wallet_terms_acceptances WHERE user_id=$1 AND terms_version='1.0'",
      [req.account.id]
    );
    if(!accepted.rowCount) return res.status(403).json({success:false,error:'Aceite os termos primeiro.'});

    client=await db.connect();
    await client.query('BEGIN');

    const rr=await client.query(
      "SELECT id FROM wallet_resellers WHERE user_id=$1 FOR UPDATE",
      [req.account.id]
    );
    if(!rr.rowCount) throw new Error('Carteira de revendedor nao encontrada.');

    const resellerId=rr.rows[0].id;
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))',[String(resellerId)]);

    const existing=await client.query(
      "SELECT id,slot FROM wallet_products WHERE reseller_id=$1 AND product_id=$2 LIMIT 1",
      [resellerId,productId]
    );

    let saved;
    let replaced=false;

    if(existing.rowCount){
      saved=(await client.query(
        "UPDATE wallet_products SET price=$3,description=$4,active=true,updated_at=NOW() WHERE reseller_id=$1 AND product_id=$2 RETURNING slot,product_id,price,description",
        [resellerId,productId,price,description]
      )).rows[0];
      replaced=true;
    }else{
      const free=await client.query(
        "SELECT s.slot FROM generate_series(1,5) AS s(slot) WHERE NOT EXISTS(SELECT 1 FROM wallet_products p WHERE p.reseller_id=$1 AND p.slot=s.slot) ORDER BY s.slot LIMIT 1",
        [resellerId]
      );

      if(!free.rowCount){
        await client.query('ROLLBACK');
        return res.status(409).json({success:false,error:'Os cinco espacos ja estao ocupados. Para substituir, cadastre novamente o mesmo ID do produto.'});
      }

      saved=(await client.query(
        "INSERT INTO wallet_products(reseller_id,slot,product_id,price,description,active) VALUES($1,$2,$3,$4,$5,true) RETURNING slot,product_id,price,description",
        [resellerId,free.rows[0].slot,productId,price,description]
      )).rows[0];
    }

    await client.query('COMMIT');
    res.json({
      success:true,
      replaced,
      product:{
        slot:Number(saved.slot),
        productId:saved.product_id,
        price:Number(saved.price).toFixed(2),
        description:saved.description||''
      },
      message:replaced?'Produto atualizado no mesmo espaco.':'Produto cadastrado no primeiro espaco livre.'
    });
  }catch(e){
    if(client) await client.query('ROLLBACK').catch(()=>{});
    console.error('[WALLET PRODUCTS SAVE]',e);
    res.status(500).json({success:false,error:e.message==='Carteira de revendedor nao encontrada.'?e.message:'Nao foi possivel salvar o produto.'});
  }finally{
    if(client) client.release();
  }
});



// Criar cobrança Pix de produto da Carteira
app.post('/api/wallet/charges', authPanel, async (req, res) => {
  try {
    const { productId, customerPhone, customerName } = req.body || {};
    if (!productId || !/^\d+$/.test(String(productId))) {
      return res.status(400).json({success:false,error:'ID do produto inválido.'});
    }

    const resellerId = req.user && (req.user.id || req.user.user_id);
    if (!resellerId) {
      return res.status(401).json({success:false,error:'Revendedor não identificado.'});
    }

    const found = await pool.query(
      `SELECT p.id, p.product_id, p.price, p.description, r.id AS reseller_id
       FROM wallet_products p
       JOIN wallet_resellers r ON r.id = p.reseller_id
       JOIN wallet_terms_acceptances t ON t.user_id = r.user_id
       WHERE r.user_id = $1 AND p.product_id = $2 AND p.active = true
       LIMIT 1`,
      [resellerId, String(productId)]
    );

    if (!found.rows.length) {
      return res.status(404).json({success:false,error:'Produto não encontrado ou inativo.'});
    }

    const product = found.rows[0];
    const efi = require('./wallet-efi');
    const charge = await efi.createCharge({
      amount: product.price,
      description: product.description || `Produto ${product.product_id}`
    });

    const saved = await pool.query(
      `INSERT INTO wallet_pix_charges
       (reseller_id, product_id, customer_phone, customer_name, amount,
        txid, pix_copy_paste, qr_code_image, status, expires_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9)
       RETURNING id, txid, amount, pix_copy_paste, qr_code_image, status, expires_at`,
      [
        product.reseller_id, product.id,
        customerPhone ? String(customerPhone).replace(/\D/g,'').slice(0,20) : null,
        customerName ? String(customerName).slice(0,120) : null,
        product.price, charge.txid, charge.pixCopyPaste,
        charge.qrCodeImage, charge.expiresAt
      ]
    );

    return res.json({success:true,charge:saved.rows[0]});
  } catch (err) {
    console.error('[WALLET PIX] Erro ao criar cobrança:', err.message);
    return res.status(500).json({success:false,error:'Não foi possível criar a cobrança Pix.'});
  }
});


// Consultar e confirmar pagamento de cobrança da Carteira
app.get('/api/wallet/charges/:txid', authPanel, async (req, res) => {
  try {
    const userId = req.user && (req.user.id || req.user.user_id);
    const txid = String(req.params.txid || '');

    if (!userId || !/^[a-f0-9]{32}$/i.test(txid)) {
      return res.status(400).json({success:false,error:'Dados inválidos.'});
    }

    const found = await pool.query(
      `SELECT c.id, c.reseller_id, c.product_id, c.amount, c.status,
              c.txid, c.end_to_end_id, c.paid_at, r.user_id
       FROM wallet_pix_charges c
       JOIN wallet_resellers r ON r.id = c.reseller_id
       WHERE c.txid = $1 AND r.user_id = $2
       LIMIT 1`,
      [txid, userId]
    );

    if (!found.rows.length) {
      return res.status(404).json({success:false,error:'Cobrança não encontrada.'});
    }

    const current = found.rows[0];

    if (current.status !== 'paid') {
      const efi = require('./wallet-efi');
      const remote = await efi.getCharge(txid);

      if (remote.status === 'CONCLUIDA') {
        const remoteAmount = Number(remote.valor && remote.valor.original);
        if (!Number.isFinite(remoteAmount) ||
            remoteAmount !== Number(current.amount)) {
          return res.status(409).json({
            success:false,
            error:'O valor confirmado pela Efí não corresponde ao valor da cobrança.'
          });
        }

        const endToEndId = remote.pix && remote.pix[0]
          ? remote.pix[0].endToEndId || null
          : null;

        const client = await pool.connect();
        try {
          await client.query('BEGIN');

          const locked = await client.query(
            `SELECT c.*, p.product_id AS product_code
             FROM wallet_pix_charges c
             JOIN wallet_products p ON p.id = c.product_id
             WHERE c.id = $1
             FOR UPDATE OF c`,
            [current.id]
          );

          if (!locked.rows.length) throw new Error('Cobrança não encontrada no fechamento.');
          const chargeRow = locked.rows[0];

          if (chargeRow.status !== 'paid') {
            await client.query(
              `UPDATE wallet_pix_charges
               SET status = 'paid',
                   end_to_end_id = COALESCE($2, end_to_end_id),
                   paid_at = COALESCE(paid_at, NOW()),
                   updated_at = NOW()
               WHERE id = $1`,
              [chargeRow.id, endToEndId]
            );

            const gross = Number(chargeRow.amount);
            const platformFee = Math.round(gross * 0.002 * 100) / 100;
            const net = Math.round((gross - platformFee) * 100) / 100;

            await client.query(
              `INSERT INTO wallet_sales
               (reseller_id, product_id, buyer_phone, product_code,
                gross_amount, efi_fee, platform_fee, net_amount,
                pix_charge_id, efi_fee_confirmed)
               VALUES ($1,$2,$3,$4,$5,0,$6,$7,$8,FALSE)
               ON CONFLICT (pix_charge_id) WHERE pix_charge_id IS NOT NULL
               DO NOTHING`,
              [
                chargeRow.reseller_id,
                chargeRow.product_id,
                chargeRow.customer_phone,
                chargeRow.product_code,
                gross,
                platformFee,
                net,
                chargeRow.id
              ]
            );
          }

          await client.query('COMMIT');
        } catch (txErr) {
          await client.query('ROLLBACK');
          throw txErr;
        } finally {
          client.release();
        }

        current.status = 'paid';
        current.end_to_end_id = endToEndId;
      }
    }

    return res.json({
      success:true,
      charge:{
        txid:current.txid,
        amount:current.amount,
        status:current.status,
        endToEndId:current.end_to_end_id,
        paidAt:current.paid_at
      }
    });
  } catch (err) {
    console.error('[WALLET PIX STATUS]', err.message);
    return res.status(500).json({success:false,error:'Não foi possível consultar o pagamento.'});
  }
});


// ===== CARTEIRA: ROTAS DO AGENTE WHATSAPP =====
async function walletAgent(req,res) {
  const d = await agentDevice(req,res);
  if (!d) return null;
  const access = agentAccess(d);
  if (access.accessBlocked) {
    res.status(403).json({success:false,error:'Acesso da conta bloqueado.',...access});
    return null;
  }
  const accepted = await db.query(
    "SELECT 1 FROM wallet_terms_acceptances WHERE user_id=$1 AND terms_version='1.0' LIMIT 1",
    [d.user_id]
  );
  if (!accepted.rowCount) {
    res.status(403).json({success:false,error:'Aceite os termos da Carteira no site primeiro.'});
    return null;
  }
  return d;
}

app.post('/api/agent/wallet/config',async(req,res)=>{
  try {
    const d=await walletAgent(req,res); if(!d)return;
    const r=await db.query(`
      SELECT wallet_cmd_save_product,wallet_cmd_generate_charge,
        wallet_cmd_save_credentials,wallet_cmd_list_products
      FROM wallet_resellers WHERE user_id=$1 LIMIT 1
    `,[d.user_id]);
    const x=r.rows[0]||{};
    res.json({success:true,settings:{
      wallet_cmd_save_product:x.wallet_cmd_save_product||'',
      wallet_cmd_generate_charge:x.wallet_cmd_generate_charge||'',
      wallet_cmd_save_credentials:x.wallet_cmd_save_credentials||'',
      wallet_cmd_list_products:x.wallet_cmd_list_products||''
    }});
  } catch(e) {
    console.error('[AGENT WALLET CONFIG]',e);
    res.status(500).json({success:false,error:'Erro ao consultar comandos da Carteira.'});
  }
});

app.post('/api/agent/wallet/products',async(req,res)=>{
  let c;
  try {
    const d=await walletAgent(req,res); if(!d)return;

    if(!req.body?.productId) {
      const listed=await db.query(`
        SELECT p.slot,p.product_id,p.price,p.description
        FROM wallet_products p
        JOIN wallet_resellers r ON r.id=p.reseller_id
        WHERE r.user_id=$1 AND p.active=true
        ORDER BY p.slot
      `,[d.user_id]);
      const bySlot=new Map(listed.rows.map(x=>[Number(x.slot),x]));
      const products=Array.from({length:5},(_,i)=>{
        const x=bySlot.get(i+1);
        return {
          slot:i+1,occupied:!!x,
          productId:x?.product_id||'',
          price:x?Number(x.price).toFixed(2):'',
          description:x?.description||''
        };
      });
      return res.json({success:true,products});
    }

    const productId=String(req.body?.productId||'').trim();
    const rawPrice=String(req.body?.price??'').trim().replace(',','.');
    const description=String(req.body?.description||'').trim().slice(0,200);
    if(!/^\d{1,32}$/.test(productId))
      return res.status(400).json({success:false,error:'ID do produto inválido.'});
    if(!/^\d{1,10}(?:\.\d{1,2})?$/.test(rawPrice)||Number(rawPrice)<=0||Number(rawPrice)>9999999999.99)
      return res.status(400).json({success:false,error:'Preço inválido.'});
    const price=Number(rawPrice).toFixed(2);

    c=await db.connect(); await c.query('BEGIN');
    const rr=await c.query('SELECT id FROM wallet_resellers WHERE user_id=$1 FOR UPDATE',[d.user_id]);
    if(!rr.rowCount) throw new Error('Carteira de revendedor não encontrada.');
    const resellerId=rr.rows[0].id;
    await c.query('SELECT pg_advisory_xact_lock(hashtext($1))',[String(resellerId)]);
    const old=await c.query(
      'SELECT id FROM wallet_products WHERE reseller_id=$1 AND product_id=$2 LIMIT 1',
      [resellerId,productId]
    );
    let saved,replaced=false;
    if(old.rowCount) {
      saved=(await c.query(`
        UPDATE wallet_products SET price=$3,description=$4,active=true,updated_at=NOW()
        WHERE reseller_id=$1 AND product_id=$2
        RETURNING slot,product_id,price,description
      `,[resellerId,productId,price,description])).rows[0];
      replaced=true;
    } else {
      const free=await c.query(`
        SELECT x.slot FROM generate_series(1,5) x(slot)
        WHERE NOT EXISTS(
          SELECT 1 FROM wallet_products p
          WHERE p.reseller_id=$1 AND p.slot=x.slot
        ) ORDER BY x.slot LIMIT 1
      `,[resellerId]);
      if(!free.rowCount) {
        await c.query('ROLLBACK'); c.release(); c=null;
        return res.status(409).json({success:false,error:'Os cinco espaços já estão ocupados. Atualize um produto usando o mesmo ID.'});
      }
      saved=(await c.query(`
        INSERT INTO wallet_products(reseller_id,slot,product_id,price,description,active)
        VALUES($1,$2,$3,$4,$5,true)
        RETURNING slot,product_id,price,description
      `,[resellerId,free.rows[0].slot,productId,price,description])).rows[0];
    }
    await c.query('COMMIT');
    res.json({success:true,replaced,product:{
      slot:Number(saved.slot),productId:saved.product_id,
      price:Number(saved.price).toFixed(2),description:saved.description||''
    }});
  } catch(e) {
    if(c) await c.query('ROLLBACK').catch(()=>{});
    console.error('[AGENT WALLET PRODUCT]',e);
    res.status(500).json({success:false,error:e.message==='Carteira de revendedor não encontrada.'?e.message:'Não foi possível salvar o produto.'});
  } finally { if(c)c.release(); }
});

app.post('/api/agent/wallet/charges',async(req,res)=>{
  try {
    const d=await walletAgent(req,res); if(!d)return;
    const productId=String(req.body?.productId||'').trim();
    const customerJid=String(req.body?.customerJid||'').trim();
    if(!/^\d{1,32}$/.test(productId))
      return res.status(400).json({success:false,error:'ID do produto inválido.'});
    if(!customerJid || customerJid.length>180)
      return res.status(400).json({success:false,error:'Cliente inválido.'});

    const found=await db.query(`
      SELECT p.id AS product_uuid,p.product_id,p.price,p.description,r.id AS reseller_id
      FROM wallet_products p
      JOIN wallet_resellers r ON r.id=p.reseller_id
      WHERE r.user_id=$1 AND p.product_id=$2 AND p.active=true
      LIMIT 1
    `,[d.user_id,productId]);
    if(!found.rowCount)
      return res.status(404).json({success:false,error:'Produto não encontrado ou inativo.'});

    const product=found.rows[0];
    const efi= require('./wallet-efi');
    const charge=await efi.createCharge({
      amount:Number(product.price),
      description:`Produto ${product.product_id} - ZuckerBots`
    });
    if(!charge?.txid || !charge?.pixCopyPaste)
      throw new Error('A Efí não retornou os dados completos da cobrança.');

    const phone=customerJid.split('@')[0].replace(/\D/g,'').slice(0,30)||null;
    await db.query(`
      INSERT INTO wallet_pix_charges
        (reseller_id,product_id,customer_phone,customer_name,amount,txid,
         loc_id,pix_copy_paste,qr_code_image,status,expires_at,created_at,updated_at)
      VALUES($1,$2,$3,NULL,$4,$5,$6,$7,$8,'pending',$9,NOW(),NOW())
    `,[
      product.reseller_id,product.product_uuid,phone,Number(product.price),
      charge.txid,charge.locId||charge.loc_id||null,
      charge.pixCopyPaste,charge.qrCodeImage||null,charge.expiresAt||null
    ]);
    res.json({success:true,charge:{
      txid:charge.txid,amount:Number(product.price),
      pixCopyPaste:charge.pixCopyPaste,
      qrCodeImage:charge.qrCodeImage||null,
      expiresAt:charge.expiresAt||null
    }});
  } catch(e) {
    console.error('[AGENT WALLET CHARGE]',e);
    res.status(500).json({success:false,error:e.message||'Não foi possível gerar a cobrança Pix.'});
  }
});

app.post('/api/agent/wallet/charges/status',async(req,res)=>{
  try {
    const d=await walletAgent(req,res); if(!d)return;
    const txid=String(req.body?.txid||'').trim();
    if(!txid || txid.length>100)
      return res.status(400).json({success:false,error:'TXID inválido.'});
    const r=await db.query(`
      SELECT c.status
      FROM wallet_pix_charges c
      JOIN wallet_resellers w ON w.id=c.reseller_id
      WHERE c.txid=$1 AND w.user_id=$2
      LIMIT 1
    `,[txid,d.user_id]);
    if(!r.rowCount)
      return res.status(404).json({success:false,error:'Cobrança não encontrada.'});
    res.json({success:true,status:r.rows[0].status==='paid'?'paid':r.rows[0].status});
  } catch(e) {
    console.error('[AGENT WALLET CHARGE STATUS]',e);
    res.status(500).json({success:false,error:'Erro ao consultar pagamento.'});
  }
});
// ===== FIM CARTEIRA: ROTAS DO AGENTE =====


app.listen(Number(process.env.PORT||3000),'127.0.0.1',()=>{
  console.log('ZuckerBots API online.');
});

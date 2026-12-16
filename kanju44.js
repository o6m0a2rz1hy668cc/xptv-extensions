
// ===== pure JS HMAC-SHA256 (no Web Crypto dependency) =====
function sha256Bytes(bytes) {
  var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]
  var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
  var len = bytes.length
  var bitLen = len * 8
  var padLen = ((len + 9 + 63) >> 6) << 6
  var m = new Uint8Array(padLen)
  m.set(bytes)
  m[len] = 0x80
  m[padLen - 4] = (bitLen >>> 24) & 0xff
  m[padLen - 3] = (bitLen >>> 16) & 0xff
  m[padLen - 2] = (bitLen >>> 8) & 0xff
  m[padLen - 1] = bitLen & 0xff
  var w = new Uint32Array(64)
  for (var off = 0; off < padLen; off += 64) {
    for (var i = 0; i < 16; i++) {
      w[i] = (m[off + i*4] << 24) | (m[off + i*4+1] << 16) | (m[off + i*4+2] << 8) | m[off + i*4+3]
    }
    for (var i2 = 16; i2 < 64; i2++) {
      var s0 = ((w[i2-15] >>> 7) | (w[i2-15] << 25)) ^ ((w[i2-15] >>> 18) | (w[i2-15] << 14)) ^ (w[i2-15] >>> 3)
      var s1 = ((w[i2-2] >>> 17) | (w[i2-2] << 15)) ^ ((w[i2-2] >>> 19) | (w[i2-2] << 13)) ^ (w[i2-2] >>> 10)
      w[i2] = (w[i2-16] + s0 + w[i2-7] + s1) | 0
    }
    var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7]
    for (var i3 = 0; i3 < 64; i3++) {
      var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))
      var ch = (e & f) ^ (~e & g)
      var temp1 = (h + S1 + ch + K[i3] + w[i3]) | 0
      var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))
      var maj = (a & b) ^ (a & c) ^ (b & c)
      var temp2 = (S0 + maj) | 0
      h = g; g = f; f = e; e = (d + temp1) | 0; d = c; c = b; b = a; a = (temp1 + temp2) | 0
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0
  }
  var out = new Uint8Array(32)
  for (var j = 0; j < 8; j++) {
    out[j*4] = (H[j] >>> 24) & 0xff
    out[j*4+1] = (H[j] >>> 16) & 0xff
    out[j*4+2] = (H[j] >>> 8) & 0xff
    out[j*4+3] = H[j] & 0xff
  }
  return out
}
function strToBytes(s) {
  var out = []
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i)
    if (c < 0x80) out.push(c)
    else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)) }
    else { out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)) }
  }
  return new Uint8Array(out)
}
function hmacSha256Hex(keyStr, msgStr) {
  var key = strToBytes(keyStr)
  var msg = strToBytes(msgStr)
  if (key.length > 64) key = sha256Bytes(key)
  var k = new Uint8Array(64); k.set(key)
  var ipad = new Uint8Array(64), opad = new Uint8Array(64)
  for (var i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c }
  var inner = new Uint8Array(64 + msg.length); inner.set(ipad); inner.set(msg, 64)
  var ih = sha256Bytes(inner)
  var outer = new Uint8Array(64 + 32); outer.set(opad); outer.set(ih, 64)
  var oh = sha256Bytes(outer)
  var hex = ''
  for (var j = 0; j < oh.length; j++) hex += (oh[j] < 16 ? '0' : '') + oh[j].toString(16)
  return hex
}

// ===== 极简 base64 编码（用于生成 feed 分页 cursor） =====
function base64Encode(str) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  const bytes = strToBytes(str)
  let out = ''
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i], b1 = i + 1 < bytes.length ? bytes[i + 1] : 0, b2 = i + 2 < bytes.length ? bytes[i + 2] : 0
    out += chars[b0 >> 2] + chars[((b0 & 3) << 4) | (b1 >> 4)]
    out += i + 1 < bytes.length ? chars[((b1 & 15) << 2) | (b2 >> 6)] : '='
    out += i + 2 < bytes.length ? chars[b2 & 63] : '='
  }
  return out
}

// ============================================================
// 看剧AI XPTV 源  (https://kanju44.com)
// 站点为 SPA，接口 /v1/* 需要 HMAC-SHA256 签名（密钥取自前端 bundle）
// 签名串: METHOD + "\n" + path+query + "\n" + timestamp + "\n" + nonce
// 播放流程: catalog 详情 -> episode token -> playback/resolve -> playback/resolve-line(需匿名会话)
// ============================================================
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'
const HOST = 'kanju44.com'
const SITE = 'https://kanju44.com'
const SIGN_KEY = '557d0e4ae929f438da6bd84412374e6086b8af09b3fed54bf22601d5bf8c54a0'
const CLIENT_NAME = 'dianyingtiantang-frontend'
const CLIENT_VERSION = '1.0.0'
const BUILD_VERSION = 'dianyingtiantang-v2026.12.14.1-liquid-player-tab-width-0202308ff4a3-web'
const PROTOCOL_VERSION = '2026-07-05.library-v2.playback-v1'

const appConfig = {
  ver: 1,
  title: '看剧AI',
  site: SITE,
  danmaku: false,
  tabs: [
    { name: '最近更新', ext: { id: 'latest' } },
    { name: '电影', ext: { id: 'movie' } },
    { name: '电视剧', ext: { id: 'series' } },
    { name: '动漫', ext: { id: 'anime' } },
    { name: '综艺', ext: { id: 'variety' } },
  ],
}

const GENRE_LIST = ['动作', '喜剧', '爱情', '科幻', '悬疑', '恐怖', '犯罪', '战争', '奇幻', '冒险', '动画', '剧情', '纪录片', '音乐', '历史', '家庭']
const SORT_LIST = [
  { v: 'updated_desc', n: '最近更新' },
  { v: 'heat_desc', n: '最热' },
  { v: 'year_desc', n: '最新年份' },
]

async function getConfig() {
  return jsonify(appConfig)
}

function buildSignHeaders(method, pathWithQuery) {
  const ts = String(Date.now())
  let nonce = ''
  for (let i = 0; i < 32; i++) nonce += Math.floor(Math.random() * 16).toString(16)
  const sig = hmacSha256Hex(SIGN_KEY, method + '\n' + pathWithQuery + '\n' + ts + '\n' + nonce)
  return {
    'User-Agent': UA,
    'Accept': 'application/json',
    'Referer': SITE + '/',
    'Origin': SITE,
    'X-AI-Movie-Site-Host': HOST,
    'x-ai-movie-client-name': CLIENT_NAME,
    'x-ai-movie-client-version': CLIENT_VERSION,
    'x-ai-movie-build-version': BUILD_VERSION,
    'x-ai-movie-protocol-version': PROTOCOL_VERSION,
    'x-ai-movie-timestamp': ts,
    'x-ai-movie-nonce': nonce,
    'x-ai-movie-signature': sig,
  }
}

function parseRespData(resp) {
  let data = resp && resp.data !== undefined ? resp.data : resp
  try { return argsify(data) } catch (e) { return JSON.parse(data) }
}

async function apiGet(pathWithQuery, cookie) {
  const headers = buildSignHeaders('GET', pathWithQuery)
  if (cookie) headers['Cookie'] = cookie
  const resp = await $fetch.get(SITE + pathWithQuery, { headers: headers })
  return parseRespData(resp)
}

async function apiPost(pathWithQuery, body, cookie) {
  const headers = buildSignHeaders('POST', pathWithQuery)
  headers['Content-Type'] = 'application/json'
  if (cookie) headers['Cookie'] = cookie
  const resp = await $fetch.post(SITE + pathWithQuery, jsonify(body), { headers: headers })
  return parseRespData(resp)
}

// ---- 匿名会话: playback/resolve-line 需要登录态，站点允许匿名注册 ----
function getConfigCookie() {
  try {
    const c = argsify($config_str)
    if (c && c.cookie) return String(c.cookie)
  } catch (e) {}
  return null
}

function getAnonCookie() {
  const cfgCookie = getConfigCookie()
  if (cfgCookie) return cfgCookie
  const cached = $cache.get('anon_session')
  if (!cached) return null
  try {
    const o = argsify(cached)
    if (o && o.cookie && o.exp > Date.now() + 60000) return o.cookie
  } catch (e) {}
  return null
}

async function ensureAnonCookie(force) {
  if (!force) {
    const cached = getAnonCookie()
    if (cached) return cached
  }
  const headers = buildSignHeaders('POST', '/v1/users/anonymous')
  headers['Content-Type'] = 'application/json'
  const resp = await $fetch.post(SITE + '/v1/users/anonymous', '{}', { headers: headers })
  let cookie = ''
  let sc = []
  if (resp && resp.headers) {
    const h = resp.headers
    if (typeof h.get === 'function') sc = h.get('set-cookie') || []
    else if (typeof h.getSetCookie === 'function') sc = h.getSetCookie() || []
    else sc = h['set-cookie'] || h['Set-Cookie'] || []
  }
  const arr = Array.isArray(sc) ? sc : [sc]
  for (let i = 0; i < arr.length; i++) {
    const first = String(arr[i] || '').split(';')[0]
    if (first.indexOf('ai_movie_session=') === 0 && first.length > 25) cookie = first
  }
  if (cookie) {
    try { $cache.set('anon_session', jsonify({ cookie: cookie, exp: Date.now() + 30 * 24 * 3600 * 1000 })) } catch (e) {}
  }
  return cookie
}

function toCard(c) {
  const seasons = (c.seasons || []).slice().sort(function (a, b) { return (b.season_number || 0) - (a.season_number || 0) })
  const seasonInfo = seasons.map(function (s) { return (s.season_label || ('第' + s.season_number + '季')) + '(' + (s.episode_count || 0) + '集)' }).join(' / ')
  return {
    vod_id: c.id || c.variant_id || '',
    vod_name: c.title || '',
    vod_pic: c.poster_url || c.carousel_url || c.backdrop_url || '',
    vod_remarks: c.remarks || String(c.year || ''),
    vod_content: (c.genres || []).join(' ') + (seasonInfo ? ' | ' + seasonInfo : ''),
    ext: {
      id: c.id || c.variant_id || '',
      work_id: c.work_id || '',
      title: c.title || '',
    },
  }
}

async function getCards(ext) {
  ext = argsify(ext)
  const id = ext.id || 'latest'
  const page = Number(ext.page) || 1
  const filters = ext.filters || {}
  const limit = 24
  let cards = []
  let filter = []

  try {
    if (id === 'latest') {
      let path = '/v1/feed/home?scope=public&mode=page&sections=3&cards=12'
      if (page > 1) {
        const cursor = base64Encode('{"section_offset":' + (page - 1) * 3 + '}')
        path += '&cursor=' + encodeURIComponent(cursor)
      }
      const j = await apiGet(path)
      const seen = {}
      ;(j.sections || []).forEach(function (s) {
        ;(s.cards || []).forEach(function (c) {
          if (c && c.id && !seen[c.id]) { seen[c.id] = 1; cards.push(toCard(c)) }
        })
      })
      return jsonify({ list: cards })
    }

    const sort = filters.sort || 'updated_desc'
    const genre = filters.genre || ''
    let path = '/v1/browse/catalog?kind=' + encodeURIComponent(id) + '&page=' + page + '&limit=' + limit + '&sort=' + encodeURIComponent(sort)
    if (genre) path += '&genre=' + encodeURIComponent(genre)
    const j = await apiGet(path)
    ;(j.cards || []).forEach(function (c) { cards.push(toCard(c)) })

    const genreVals = [{ n: '全部', v: '' }].concat(GENRE_LIST.map(function (g) { return { n: g, v: g } }))
    filter = [
      { key: 'sort', name: '排序', init: 'updated_desc', value: SORT_LIST.map(function (s) { return { n: s.n, v: s.v } }) },
      { key: 'genre', name: '类型', init: '', value: genreVals },
    ]
  } catch (e) {
    $print('看剧AI getCards err: ' + e)
  }

  return jsonify({ list: cards, filter: filter })
}

async function getLineOptions(det) {
  const eps = (det.episodes || []).filter(function (e) { return e.episode_track !== 'extras' })
  const ep = eps[0] || (det.episodes || [])[0]
  if (!ep || !ep.token) return []
  const path = '/v1/playback/resolve/' + encodeURIComponent(ep.token) + '?view=compact' +
    (det.content_kind ? '&content_kind=' + encodeURIComponent(det.content_kind) : '') +
    (det.episode_count ? '&episode_count=' + encodeURIComponent(det.episode_count) : '')
  let rv = await apiGet(path)
  if (!rv || !rv.line_options || !rv.line_options.length) {
    try {
      const cookie = await ensureAnonCookie(false)
      rv = await apiGet(path, cookie)
    } catch (e) {}
  }
  return (rv && rv.line_options) || []
}

async function getTracks(ext) {
  ext = argsify(ext)
  let list = []
  const id = ext.id
  if (!id) return jsonify({ list: list })
  try {
    const det = await apiGet('/v1/catalog/' + encodeURIComponent(id))
    const episodes = (det.episodes || []).slice()
    const mainEps = episodes.filter(function (e) { return e.episode_track !== 'extras' })
    const extras = episodes.filter(function (e) { return e.episode_track === 'extras' })
    const lines = await getLineOptions(det)

    const makeTrack = function (e, line) {
      const te = { token: e.token, content_kind: det.content_kind, episode_count: det.episode_count }
      if (line) { te.provider_id = line.provider_id || ''; te.play_from = line.play_from || ''; te.line_label = line.display_label || line.label || '' }
      return { name: e.title || '正片', pan: '', ext: te }
    }

    if (lines.length) {
      // 按线路分组：每个分组是一条线路，里面是该线路的全部剧集
      const seen = {}
      const groups = []
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i]
        const key = (l.provider_id || '') + '|' + (l.play_from || '') + '|' + (l.display_label || l.label || '')
        if (seen[key]) continue
        seen[key] = 1
        const label = l.display_label || l.label || l.provider_name || l.provider_id || ('线路' + (groups.length + 1))
        const tracks = (mainEps.length ? mainEps : episodes).map(function (e) { return makeTrack(e, l) })
        if (tracks.length) groups.push({ title: label, tracks: tracks })
        if (groups.length >= 50) break
      }
      if (groups.length) list = groups
      if (extras.length) {
        list.push({ title: '花絮', tracks: extras.map(function (e) { return makeTrack(e, null) }) })
      }
    }

    if (!list.length) {
      if (mainEps.length) list.push({ title: '正片', tracks: mainEps.map(function (e) { return makeTrack(e, null) }) })
      if (extras.length) list.push({ title: '花絮', tracks: extras.map(function (e) { return makeTrack(e, null) }) })
    }
  } catch (e) {
    $print('看剧AI getTracks err: ' + e)
  }
  return jsonify({ list: list })
}

async function resolveOneLine(line, cookie) {
  if (!line) return ''
  if (line.url_kind === 'm3u8' || line.url_kind === 'mp4') {
    if (line.url && line.url.indexOf('resolve://') !== 0) return line.url
    return ''
  }
  let ticket = line.resolve_ticket || ''
  if (!ticket && line.url && line.url.indexOf('resolve://') === 0) ticket = line.url.slice(10)
  if (!ticket) return ''
  let j = await apiPost('/v1/playback/resolve-line?view=compact', { ticket: ticket }, cookie)
  if (!j || !j.line || !j.line.url) {
    cookie = await ensureAnonCookie(true)
    j = await apiPost('/v1/playback/resolve-line?view=compact', { ticket: ticket }, cookie)
  }
  if (j && j.line && j.line.url && j.line.url.indexOf('resolve://') !== 0) return j.line.url
  return ''
}

async function getPlayinfo(ext) {
  ext = argsify(ext)
  const token = ext.token
  if (!token) return jsonify({ urls: [], headers: [] })
  try {
    let cookie = await ensureAnonCookie(false)
    let path = '/v1/playback/resolve/' + encodeURIComponent(token) + '?view=compact'
    if (ext.content_kind) path += '&content_kind=' + encodeURIComponent(ext.content_kind)
    if (ext.episode_count) path += '&episode_count=' + encodeURIComponent(ext.episode_count)
    let rv = await apiGet(path, cookie)
    if (!rv || !rv.line_options || !rv.line_options.length) {
      cookie = await ensureAnonCookie(true)
      rv = await apiGet(path, cookie)
    }
    const lines = (rv && rv.line_options) || []
    const urls = []
    let chosen = null
    if (ext.provider_id || ext.play_from) {
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i]
        if ((!ext.provider_id || l.provider_id === ext.provider_id) && (!ext.play_from || l.play_from === ext.play_from)) { chosen = l; break }
      }
    }
    if (!chosen) {
      for (let i = 0; i < lines.length; i++) { if (lines[i].selected) { chosen = lines[i]; break } }
    }
    if (!chosen) chosen = lines[0]
    if (chosen) {
      try {
        const u = await resolveOneLine(chosen, cookie)
        if (u) urls.push(u)
      } catch (e) {
        $print('看剧AI resolve chosen line err: ' + e)
      }
    }
    // 选中线路解析失败时回退到站点默认线路
    if (!urls.length && lines.length) {
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i]
        if (l === chosen) continue
        if (!l.selected && l.url_kind !== 'm3u8' && l.url_kind !== 'mp4') continue
        try {
          const u = await resolveOneLine(l, cookie)
          if (u) { urls.push(u); break }
        } catch (e) {}
      }
    }
    // 附加直链线路作为备用
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i]
      if (l === chosen) continue
      if (l.url_kind === 'm3u8' || l.url_kind === 'mp4') {
        if (l.url && l.url.indexOf('resolve://') !== 0 && urls.indexOf(l.url) === -1) urls.push(l.url)
      }
    }
    if (urls.length) {
      return jsonify({ urls: urls, headers: [{ 'User-Agent': UA, 'Referer': SITE + '/' }], danmaku: false })
    }
  } catch (e) {
    $print('看剧AI getPlayinfo err: ' + e)
  }
  return jsonify({ urls: [], headers: [] })
}

async function search(ext) {
  ext = argsify(ext)
  const text = (ext.text || '').trim()
  const page = Number(ext.page) || 1
  let cards = []
  if (!text) return jsonify({ list: cards })
  try {
    const path = '/v1/browse/catalog?q=' + encodeURIComponent(text) + '&page=' + page + '&limit=24'
    const j = await apiGet(path)
    ;(j.cards || []).forEach(function (c) { cards.push(toCard(c)) })
  } catch (e) {
    $print('看剧AI search err: ' + e)
  }
  return jsonify({ list: cards })
}

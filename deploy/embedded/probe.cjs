const fs = require('node:fs')
const { Client } = require('ssh2')
const base = '/opt/ssh-mcp/'
const mainKey = Buffer.from(fs.readFileSync(0, 'utf8').trim(), 'base64')
if (!mainKey.length) throw new Error('Missing local host pin')
const privateKey = fs.readFileSync(base + 'config/id_ed25519')
const host = Buffer.from(fs.readFileSync(base + 'auth/host.pub', 'utf8').split(' ')[1], 'base64')
function probe(command, expected, main = false) {
  return new Promise((resolve, reject) => {
    const client = new Client()
    let verified = false
    let offered = false
    client.on('error', err => {
      if (main && verified && offered && err.level === 'client-authentication') resolve()
      else reject(new Error('SSH verification failed'))
    })
    client.on('ready', () => {
      if (main) {
        client.end()
        return reject(new Error('Unexpected main SSH access'))
      }
      client.exec(command, (err, stream) => {
        if (err) return reject(err)
        let result = ''
        stream.on('data', data => { result += data.toString() })
        stream.on('close', code => {
          client.end()
          if (code !== expected || (code === 0 && !/^uid=792\(mcpviewer\)/.test(result))) {
            return reject(new Error('Forced command check failed'))
          }
          resolve()
        })
      })
    })
    client.connect({
      host: main ? process.argv[2] : '127.0.0.1', port: main ? 22 : 2222,
      algorithms: { serverHostKey: ['ssh-ed25519'] }, username: 'mcpviewer', readyTimeout: 5000,
      hostVerifier: key => {
        verified = main ? key.equals(mainKey) && !key.equals(host) : key.equals(host)
        return verified
      },
      authHandler: () => {
        if (offered) return false
        offered = true
        return { type: 'publickey', username: 'mcpviewer', key: privateKey }
      }
    })
  })
}
async function verify() {
  await probe('id', 0)
  await probe('pwd', 126)
  await probe('', 0, true)
  console.log('Viewer command, negative test and main SSH rejection passed')
}
verify().catch(err => { console.error(err.message); process.exit(1) })

import { createServer, type ServerResponse } from 'node:http'

import { networkAddress } from '../network/address.ts'

import Metadata from './metadata.ts'

import type { Http2ServerResponse } from 'node:http2'
import type File from 'webtorrent/lib/file'
import type Torrent from 'webtorrent/lib/torrent.js'

export default new class Attachments {
  destroyed = false
  filemap = new Map<string, File>()
  metadatamap = new WeakMap<File, Metadata>()
  registered = new Set<string>()
  server = createServer((req, res) => this.serve(req.url ?? '/', res)).listen()

  async serve (url: string, res: ServerResponse | Http2ServerResponse) {
    try {
      const { pathname } = new URL(url, 'http://localhost')
      const parts = pathname.split('/').slice(1)
      const pgs = parts[0] === 'pgs'
      const [hashid, number] = pgs ? parts.slice(1) : parts
      if (!hashid || !number) throw new Error('Invalid request')

      const file = this.filemap.get(hashid)
      if (!file) throw new Error('File not found')

      const metadata = this.metadatamap.get(file)
      if (!metadata) throw new Error('Metadata not found')

      if (pgs) {
        const track = Number(number)
        const blocks = metadata.pgs.get(track)
        if (!blocks) throw new Error('Track not found')

        // @ts-expect-error weird http2 assert
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Access-Control-Allow-Origin': '*' })
        // blocks are parsed while the video plays, so the response stays open
        const write = (block: Uint8Array, trackNumber: number) => {
          // @ts-expect-error weird http2 assert
          if (trackNumber === track) res.write(block)
        }
        for (const block of blocks.values()) write(block, track)
        metadata.on('pgs', write)
        res.on('close', () => metadata.off('pgs', write))
        return
      }

      const attachment = (await metadata.getAttachments())[Number(number)]
      if (!attachment) throw new Error('Attachment not found')

      // @ts-expect-error weird http2 assert
      res.writeHead(200, { 'Content-Type': String(attachment.mimetype), 'Access-Control-Allow-Origin': '*' })
      res.end(attachment.data instanceof Buffer ? attachment.data : Buffer.from(''))
    } catch (err) {
      // @ts-expect-error weird http2 assert
      res.writeHead(500, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }))
    }
  }

  _metadata (hash: string, id: number) {
    const file = this.filemap.get(hash + id)
    if (!file) return
    const meta = this.metadatamap.get(file)
    if (meta) return meta
    const metadata = new Metadata(file)
    this.metadatamap.set(file, metadata)
    return metadata
  }

  subtitle (hash: string, id: number, cb: (subtitle: { text: string, time: number, duration: number }, trackNumber: number) => void) {
    const metadata = this._metadata(hash, id)
    if (!metadata) throw new Error('File not found')
    metadata.removeAllListeners('subtitle')
    metadata.on('subtitle', (a, b) => cb(a, b))
  }

  register (torrent: Torrent) {
    const hash = torrent.infoHash
    if (this.registered.has(hash)) return
    this.registered.add(hash)

    torrent.files.forEach((file, id) => {
      // eslint-disable-next-line @typescript-eslint/prefer-nullish-coalescing
      if (file.name.endsWith('.mkv') || file.name.endsWith('.webm')) {
        this.filemap.set(hash + id, file)
        file.on('iterator', ({ iterator }: { iterator: AsyncIterable<Uint8Array> }, cb: (it: AsyncIterable<Uint8Array>) => void) => {
          if (this.destroyed) return cb(iterator)
          cb(this._metadata(hash, id)?.parseStream(iterator) ?? iterator)
        })
      }
    })
    torrent.once('close', () => {
      this.registered.delete(hash)
      for (const [key] of [...this.filemap]) {
        if (key.startsWith(hash)) this.filemap.delete(key)
      }
    })
  }

  async attachments (hash: string, id: number) {
    const metadata = this._metadata(hash, id)
    if (!metadata) throw new Error('File not found')

    const lan = networkAddress()
    return (await metadata.getAttachments()).map(({ filename, mimetype }, number) => {
      const addr = this.server.address()
      if (!addr || typeof addr === 'string') throw new Error('Server not listening')
      const suffix = ':' + addr.port + '/' + hash + id + '/' + number
      return { filename, mimetype, id, url: 'http://localhost' + suffix, lan: 'http://' + lan + suffix }
    })
  }

  chapters (hash: string, id: number) {
    const metadata = this._metadata(hash, id)
    if (!metadata) throw new Error('File not found')
    return metadata.getChapters()
  }

  async tracks (hash: string, id: number) {
    const metadata = this._metadata(hash, id)
    if (!metadata) throw new Error('File not found')

    const addr = this.server.address()
    if (!addr || typeof addr === 'string') throw new Error('Server not listening')
    const tracks = await metadata.getTracks()
    for (const track of tracks) {
      if (track.type === 'pgs') track.url = 'http://localhost:' + addr.port + '/pgs/' + hash + id + '/' + track.number
    }
    return tracks
  }

  async destroy () {
    this.destroyed = true
    await new Promise(resolve => this.server.close(resolve))
  }
}()

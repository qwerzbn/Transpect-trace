import {readFile} from 'node:fs/promises'
import {build} from 'esbuild'

// Keep runtime assets self-contained, including the licenses of bundled libraries.
const notices = await Promise.all(['react', 'react-dom', 'scheduler', 'lucide-react'].map(async name =>
  name + '\n' + (await readFile('node_modules/' + name + '/LICENSE', 'utf8')).trim().replaceAll('\r\n', '\n')
))
await build({
  entryPoints: {'app': 'src/app.tsx'},
  outdir: 'static',
  bundle: true,
  minify: true,
  charset: 'utf8',
  target: 'es2022',
  legalComments: 'none',
  footer: {js: '/*\n' + notices.join('\n\n') + '\n*/'},
  logLevel: 'info',
})

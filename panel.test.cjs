const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const vm = require('node:vm')
const {execFileSync} = require('node:child_process')
test('shell receives exactly one verbatim argument', () => {
  const html = fs.readFileSync('panel.html','utf8')
  const code = html.match(/<script id="quoting">([\s\S]*?)<\/script>/)[1]
  const quote = vm.runInNewContext(code + '; shellQuote')
  const value = "task 'example' $(echo other) `date`"
  assert.equal(execFileSync('/bin/zsh',['-c',"printf %s " + quote(value)],{encoding:'utf8'}),value)
})

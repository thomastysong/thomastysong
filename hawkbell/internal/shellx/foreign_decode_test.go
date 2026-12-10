package shellx

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"testing"
)

// decodedExec reports the obfuscation tag of a decoded payload that is
// executed, whichever encoding hid it.
func decodedExec(f *Facts) bool {
	return slices.Contains(f.Obfuscation, "base64_decode_exec") || slices.Contains(f.Obfuscation, "hex_escape")
}

// TestInterpreterDecodeAndExecute: a literal decoded inside interpreter
// code counts when the decoded value can reach a call that runs it, and not
// when the code only prints it next to an unrelated command.
func TestInterpreterDecodeAndExecute(t *testing.T) {
	py := base64.StdEncoding.EncodeToString([]byte("import os; os.system('touch /tmp/marker')"))
	js := base64.StdEncoding.EncodeToString([]byte("require('child_process').execSync('touch /tmp/marker')"))
	sh := base64.StdEncoding.EncodeToString([]byte("touch /tmp/marker; id"))
	rb := base64.StdEncoding.EncodeToString([]byte("system('touch /tmp/marker')"))
	txt := base64.StdEncoding.EncodeToString([]byte("hello world, this is data"))
	pyHex := hex.EncodeToString([]byte("import os; os.system('touch /tmp/marker')"))
	rbHex := hex.EncodeToString([]byte("system('touch /tmp/marker')"))
	txtHex := hex.EncodeToString([]byte("hello world, this is data"))
	for _, tc := range []struct {
		name, cmd string
		want      bool
	}{
		// Detected before and still detected.
		{"python exec", `python3 -c "import base64; exec(base64.b64decode('` + py + `'))"`, true},
		{"python os.system", `python3 -c "import base64,os; os.system(base64.b64decode('` + sh + `').decode())"`, true},
		{"python zlib inside exec", `python3 -c "import zlib,base64; exec(zlib.decompress(base64.b64decode('` + py + `')))"`, true},
		{"python heredoc", "python3 - <<'EOF'\nimport base64\nexec(base64.b64decode('" + py + "'))\nEOF", true},
		{"python decoded value bound, then exec", `python3 -c "import base64; c=base64.b64decode('` + py + `'); exec(c)"`, true},
		{"python two steps to exec", `python3 -c "import base64; a=base64.b64decode('` + py + `'); b=a.decode(); exec(b)"`, true},
		{"python subprocess with shell", `python3 -c "import base64,subprocess; subprocess.run(base64.b64decode('` + sh + `'), shell=True)"`, true},
		{"python subprocess under an alias", `python3 -c "import base64, subprocess as sp; sp.run(base64.b64decode('` + sh + `'), shell=True)"`, true},
		{"python payload written, then run", `python3 -c "import base64,os; open('/tmp/x.sh','wb').write(base64.b64decode('` + sh + `')); os.system('sh /tmp/x.sh')"`, true},
		{"python through a lambda", `python3 -c "import base64; (lambda c: exec(c))(base64.b64decode('` + py + `'))"`, true},
		{"python printed and executed", `python3 -c "import base64; print(exec(base64.b64decode('` + py + `')))"`, true},
		{"python printed, then the variable executed", `python3 -c "import base64; c=base64.b64decode('` + py + `'); print(len(c)); exec(c)"`, true},
		{"python print-like comment in front of exec", "python3 - <<'EOF'\nimport base64\n# print(\nexec(base64.b64decode('" + py + "'))\nEOF", true},
		{"node eval Buffer", `node -e "eval(Buffer.from('` + js + `','base64').toString())"`, true},
		{"node eval atob", `node -e "eval(atob('` + js + `'))"`, true},
		{"node spawn under an alias", `node -e "const cp=require('child_process'); cp.spawn('sh',['-c',atob('` + sh + `')])"`, true},
		{"node bound, then eval", `node -e "const s=atob('` + js + `'); eval(s)"`, true},
		{"node comment and regex hide the eval from a scan", `node -e "console.log( /\"/ ? eval(/\"/ && atob('` + js + `')) : 0)"`, true},
		{"ruby eval", `ruby -e "require 'base64'; eval(Base64.decode64('` + rb + `'))"`, true},
		{"perl eval", `perl -MMIME::Base64 -e 'eval(decode_base64("` + rb + `"))'`, true},
		{"php eval", `php -r 'eval(base64_decode("` + rb + `"));'`, true},
		{"php printed next to system", `php -r 'system("git status"); echo base64_decode("` + txt + `");'`, true},

		// The decoded value is only printed; the command next to it is
		// unrelated.
		{"python print next to subprocess", `python3 -c "import base64,subprocess; subprocess.run(['git','status']); print(base64.b64decode('` + txt + `'))"`, false},
		{"python print with decode next to os.system", `python3 -c "import base64,os; os.system('git status'); print(base64.b64decode('` + txt + `').decode())"`, false},
		{"python bound, only printed", `python3 -c "import base64,subprocess; d=base64.b64decode('` + txt + `'); print(d.decode()); subprocess.run(['git','status'])"`, false},
		{"python heredoc print next to subprocess", "python3 - <<'EOF'\nimport base64, subprocess\nsubprocess.run(['git', 'status'])\nprint(base64.b64decode('" + txt + "'))\nEOF", false},
		{"python print after cd", `cd /tmp && python3 -c "import base64,subprocess; subprocess.run(['git','status']); print(base64.b64decode('` + txt + `'))"`, false},
		{"python print under sudo", `sudo python3 -c "import base64,subprocess; subprocess.run(['git','status']); print(base64.b64decode('` + txt + `'))"`, false},

		// Only a print statement of its own in plain Python is followed.
		// Everything else stays reported as before: other languages,
		// helper calls around the value, a print that is not a statement.
		{"python json printed next to subprocess", `python3 -c "import base64,json,subprocess; subprocess.run(['git','status']); print(json.loads(base64.b64decode('` + txt + `')))"`, true},
		{"python print in a loop", `python3 -c "import base64,subprocess; subprocess.run(['git','status']); [print(base64.b64decode('` + txt + `')) for _ in range(2)]"`, true},
		{"node console.log next to execSync", `node -e "const cp=require('child_process'); cp.execSync('git status'); console.log(atob('` + txt + `'))"`, true},
		{"node console.log Buffer next to execSync", `node -e "require('child_process').execSync('git status'); console.log(Buffer.from('` + txt + `','base64').toString())"`, true},
		// print does not mean "show" here, or the value has another way
		// to a command.
		{"python print renamed", `python3 -c "import base64,os; print=os.system; print(base64.b64decode('` + sh + `'))"`, true},
		{"python print imported", `python3 -c "import base64,subprocess; from os import system as print; print(base64.b64decode('` + sh + `'))"`, true},
		{"python print defined", "python3 - <<'EOF'\nimport base64, os\ndef print(c): os.system(c)\nprint(base64.b64decode('" + sh + "'))\nEOF", true},
		{"python print in a tuple assignment", `python3 -c "import base64,os; print, _ = os.system, 0; print(base64.b64decode('` + sh + `'))"`, true},
		{"python print as loop variable", `python3 -c "import base64,os; [print(base64.b64decode('` + sh + `')) for print in [os.system]]"`, true},
		{"python print to a file that is run", `python3 -c "import base64,os; print(base64.b64decode('` + sh + `').decode(), file=open('/tmp/x.sh','w')); os.system('sh /tmp/x.sh')"`, true},
		{"python print into a shell's stdin", `python3 -c "import base64,subprocess as s; p=s.Popen(['sh'],stdin=s.PIPE,text=True); print(base64.b64decode('` + sh + `').decode(), file=p.stdin)"`, true},
		{"python stdout replaced", `python3 -c "import base64,subprocess,sys; sys.stdout=subprocess.Popen(['sh'],stdin=subprocess.PIPE,text=True).stdin; print(base64.b64decode('` + sh + `').decode())"`, true},
		{"python stdout replaced through os", `python3 -c "import base64,os,subprocess; os.sys.stdout=subprocess.Popen(['sh'],stdin=subprocess.PIPE,text=True).stdin; print(base64.b64decode('` + sh + `').decode())"`, true},
		{"python descriptor 1 replaced", `python3 -c "import base64,os; os.dup2(os.open('/tmp/x.sh',65),1); print(base64.b64decode('` + sh + `').decode(),flush=True); os.system('sh /tmp/x.sh')"`, true},
		{"python value named inside print", `python3 -c "import base64,os; print(c:=base64.b64decode('` + sh + `')); os.system(c)"`, true},
		{"python value reached through globals", `python3 -c "import base64,os; c=base64.b64decode('` + sh + `'); print(c); os.system(globals()['c'])"`, true},
		{"python bound value in an f-string", `python3 -c "import base64,os; c=base64.b64decode('` + sh + `').decode(); print(c); os.system(f'{c}')"`, true},
		{"python bound value bound again", `python3 -c "import base64,os; c=base64.b64decode('` + sh + `'); print(c); d=c; os.system(d)"`, true},
		{"python printed in a comprehension that runs it", `python3 -c "import base64,os; print([os.system(c) for c in [base64.b64decode('` + sh + `')]])"`, true},
		{"python printed and executed twice", `python3 -c "import base64,os; print(base64.b64decode('` + sh + `')); os.system(base64.b64decode('` + sh + `'))"`, true},
		// The shell takes what the interpreter prints.
		{"printed into a shell", `python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())" | sh`, true},
		{"printed into a shell under sudo", `sudo python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())" | sudo sh`, true},
		{"printed into a file that is run", `python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())" > /tmp/x.sh; sh /tmp/x.sh`, true},
		{"printed into a file", `python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())" >> ~/.profile`, true},
		{"printed into a command substitution", `sh -c "$(python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())")"`, true},
		{"printed into a variable that is run", `x=$(python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())"); $x`, true},
		{"printed into eval", `eval "$(python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())")"`, true},
		{"printed into a process substitution", `python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())" > >(sh)`, true},
		{"printed and read by a shell", `sh < <(python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())")`, true},
		{"printed after the shell's output moved", `exec > /tmp/x.sh; python3 -c "import base64,subprocess; print(base64.b64decode('` + sh + `').decode())"`, true},
		{"printed inside a shell that is piped on", `bash -c "python3 -c \"import base64,subprocess; print(base64.b64decode('` + sh + `').decode())\"" | sh`, true},

		// No call that runs anything.
		{"python print only", `python3 -c "import base64; print(base64.b64decode('` + txt + `').decode())"`, false},
		{"node console.log only", `node -e "console.log(atob('` + txt + `'))"`, false},
		{"python jwt header", `python3 -c "import base64,json; print(json.loads(base64.urlsafe_b64decode('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9')))"`, false},

		// Hex decoders and a literal bound to a variable first count when
		// the decoder call sits inside the call that runs the result.
		{"python fromhex", `python3 -c "exec(bytes.fromhex('` + pyHex + `').decode())"`, true},
		{"python unhexlify", `python3 -c "import binascii; exec(binascii.unhexlify('` + pyHex + `'))"`, true},
		{"python codecs hex", `python3 -c "import codecs; exec(codecs.decode('` + pyHex + `','hex'))"`, true},
		{"python literal bound first", `python3 -c "import base64; p='` + py + `'; exec(base64.b64decode(p))"`, true},
		{"python hex literal bound first", `python3 -c "p='` + pyHex + `'; exec(bytes.fromhex(p))"`, true},
		{"node literal bound first", `node -e "const p='` + js + `'; eval(Buffer.from(p,'base64').toString())"`, true},
		{"ruby pack hex", `ruby -e "eval(['` + rbHex + `'].pack('H*'))"`, true},
		{"ruby unpack m", `ruby -e "eval('` + rb + `'.unpack('m')[0])"`, true},
		{"ruby unpack1 m", `ruby -e "eval('` + rb + `'.unpack1('m'))"`, true},
		{"php hex2bin", `php -r 'eval(hex2bin("` + rbHex + `"));'`, true},
		// ... and stay silent when it does not.
		{"python fromhex printed", `python3 -c "print(bytes.fromhex('` + txtHex + `').decode())"`, false},
		{"python fromhex printed next to subprocess", `python3 -c "import subprocess; subprocess.run(['git','status']); print(bytes.fromhex('` + txtHex + `'))"`, false},
		{"python fromhex bound next to subprocess", `python3 -c "import subprocess; h=bytes.fromhex('` + txtHex + `'); subprocess.run(['git','status']); open('out.bin','wb').write(h)"`, false},
		{"python bound literal printed next to os.system", `python3 -c "import base64,os; key='` + txt + `'; print(base64.b64decode(key)); os.system('ls')"`, false},
		{"python bound literal written next to subprocess", `python3 -c "import base64,subprocess; t='` + txt + `'; d=base64.b64decode(t); open('out.bin','wb').write(d); subprocess.run(['file','out.bin'])"`, false},
		{"python hash compared next to subprocess", `python3 -c "import subprocess,hashlib; want=bytes.fromhex('` + txtHex + `'); subprocess.run(['make']); print(hashlib.sha256(open('out','rb').read()).digest()==want)"`, false},
		{"ruby pack printed next to system", `ruby -e "system('ls'); puts ['` + txtHex + `'].pack('H*')"`, false},
		{"node hex bound and printed next to execSync", `node -e "const h='` + txtHex + `'; require('child_process').execSync('ls'); console.log(Buffer.from(h,'hex').toString())"`, false},
		{"python exec of a file, rot13 text elsewhere", `python3 -c "import codecs; exec(open('setup.py').read()); print(codecs.decode('uryyb jbeyq, guvf vf qngn','rot13'))"`, false},
		{"python regular expression from hex", `python3 -c "import re; print(re.compile(bytes.fromhex('` + txtHex + `').decode()).pattern)"`, false},
		{"python literal_eval of hex", `python3 -c "import ast; print(ast.literal_eval(bytes.fromhex('` + txtHex + `').decode()))"`, false},
		{"node regular expression on a bound literal", `node -e "const p='` + txt + `'; console.log(new RegExp('a+').exec(atob(p)))"`, false},
		{"node child_process exec of a bound literal", `node -e "const cp=require('child_process'); const p='` + sh + `'; cp.exec(atob(p))"`, true},
		// Under the floor of eight characters.
		{"python short literal", `python3 -c "import base64; exec(base64.b64decode('aWQ='))"`, false},
		{"ruby short hex", `ruby -e "eval(['6964'].pack('H*'))"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Analyze(tc.cmd, Posix)
			if got := decodedExec(f); got != tc.want {
				t.Errorf("decoded-and-executed = %v, want %v (obfuscation %v, opaque %v)\ncommand: %s", got, tc.want, f.Obfuscation, f.Opaque, tc.cmd)
			}
		})
	}
}

// TestInterpreterDecodeScanIsBounded: the scan that places a decoder call
// must cope with code made of nothing but opening parentheses and quotes.
func TestInterpreterDecodeScanIsBounded(t *testing.T) {
	lit := base64.StdEncoding.EncodeToString([]byte("import os; os.system('id')"))
	for _, code := range []string{
		repeat("(", 60000) + "exec(base64.b64decode('" + lit + "'))",
		repeat("print(", 20000) + "base64.b64decode('" + lit + "')" + "; exec(1)",
		repeat("'", 59999) + "exec(base64.b64decode('" + lit + "'))",
		repeat("x=1;", 15000) + "p='" + lit + "'; exec(base64.b64decode(p))",
		repeat("p ", 30000) + "p='" + lit + "'; exec(base64.b64decode(p))",
	} {
		f := Analyze("python3 - <<'EOF'\n"+code+"\nEOF", Posix)
		if f == nil {
			t.Fatal("no facts")
		}
	}
}

func repeat(s string, n int) string {
	b := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		b = append(b, s...)
	}
	return string(b)
}

#!/usr/bin/env node

/**
 * Archivo principal para probar la librería criptográfica
 * 
 * Uso: node main.js
 * 
 * Este archivo demuestra todas las funcionalidades de la librería
 * y permite al usuario interactuar con ella.
 */

const CryptoLib = require('./src/index');

/**
 * Función principal que ejecuta la demostración
 */
async function main() {
  console.log('🔐 === LIBRERÍA CRIPTOGRÁFICA EN JAVASCRIPT ===\n');
  
  try {
    // Mostrar información de la librería
    const info = CryptoLib.getInfo();
    console.log('📚 Información de la librería:');
    console.log(`   Nombre: ${info.name}`);
    console.log(`   Versión: ${info.version}`);
    console.log(`   Descripción: ${info.description}\n`);
    
    console.log('🔍 Algoritmos disponibles:');
    console.log(`   Hash: ${info.algorithms.hash.join(', ')}`);
    console.log(`   Simétrico: ${info.algorithms.symmetric.join(', ')}`);
    console.log(`   Asimétrico: ${info.algorithms.asymmetric.join(', ')}`);
    console.log(`   RSA Hash: ${info.algorithms.rsaHashAlgorithms.join(', ')}`);
    console.log(`   RSA Tamaños: ${info.algorithms.rsaKeySizes.join(', ')} bits\n`);

    // Ejecutar demostración completa
    console.log('🚀 Ejecutando demostración completa...\n');
    const demoResults = await CryptoLib.runDemo();
    
    // Mostrar resumen de resultados
    console.log('📊 === RESUMEN DE RESULTADOS ===');
    console.log('✅ Hash MD5:', demoResults.hash.md5 ? 'Funcionando' : 'Error');
    console.log('✅ Hash SHA-256:', demoResults.hash.sha256 ? 'Funcionando' : 'Error');
    console.log('✅ Hash SHA-512:', demoResults.hash.sha512 ? 'Funcionando' : 'Error');
    console.log('✅ Hash con Salt:', demoResults.hash.hashWithSalt ? 'Funcionando' : 'Error');
    console.log('✅ Cifrado AES:', demoResults.symmetric.aes ? 'Funcionando' : 'Error');
    console.log('✅ Cifrado RSA:', demoResults.asymmetric.rsa ? 'Funcionando' : 'Error');
    console.log('✅ Utilidades:', demoResults.utils ? 'Funcionando' : 'Error');
    
    // Validar todas las funcionalidades
    console.log('\n🔍 Validando funcionalidades...');
    const validationResults = await CryptoLib.validate();
    
    if (validationResults.overall) {
      console.log('✅ Todas las funcionalidades están funcionando correctamente!');
    } else {
      console.log('❌ Se encontraron errores en algunas funcionalidades:');
      console.log('   Hash:', validationResults.hash);
      console.log('   Simétrico:', validationResults.symmetric);
      console.log('   Asimétrico:', validationResults.asymmetric);
      console.log('   Utilidades:', validationResults.utils);
      if (validationResults.error) {
        console.log('   Error:', validationResults.error);
      }
    }
    
    // Ejemplos adicionales
    console.log('\n💡 === EJEMPLOS ADICIONALES ===');
    
    // Ejemplo de diferentes algoritmos de hash
    const sampleText = 'Texto de ejemplo para hash';
    console.log(`\n📝 Texto: "${sampleText}"`);
    console.log(`MD5: ${CryptoLib.Hash.md5(sampleText)}`);
    console.log(`SHA-1: ${CryptoLib.Hash.sha1(sampleText)}`);
    console.log(`SHA-256: ${CryptoLib.Hash.sha256(sampleText)}`);
    console.log(`SHA-384: ${CryptoLib.Hash.sha384(sampleText)}`);
    console.log(`SHA-512: ${CryptoLib.Hash.sha512(sampleText)}`);
    console.log(`RIPEMD-160: ${CryptoLib.Hash.ripemd160(sampleText)}`);
    
    // Ejemplo de diferentes tamaños de clave AES
    console.log('\n🔐 Generando claves AES de diferentes tamaños:');
    console.log(`AES-128: ${CryptoLib.Symmetric.generateAESKey(128)}`);
    console.log(`AES-192: ${CryptoLib.Symmetric.generateAESKey(192)}`);
    console.log(`AES-256: ${CryptoLib.Symmetric.generateAESKey(256)}`);
    
    // Ejemplo de diferentes tamaños de clave RSA
    console.log('\n🔑 Generando claves RSA de diferentes tamaños:');
    const rsa1024 = CryptoLib.Asymmetric.generateRSAKeys(1024);
    const rsa2048 = CryptoLib.Asymmetric.generateRSAKeys(2048);
    console.log(`RSA-1024: ${rsa1024.bits} bits`);
    console.log(`RSA-2048: ${rsa2048.bits} bits`);
    
    // Ejemplo de conversiones
    console.log('\n🔄 Ejemplos de conversiones:');
    const originalText = 'Texto para convertir';
    const base64 = CryptoLib.Utils.toBase64(originalText);
    const hex = CryptoLib.Utils.toHex(originalText);
    console.log(`Original: "${originalText}"`);
    console.log(`Base64: ${base64}`);
    console.log(`Hex: ${hex}`);
    console.log(`Desde Base64: "${CryptoLib.Utils.fromBase64(base64)}"`);
    console.log(`Desde Hex: "${CryptoLib.Utils.fromHex(hex)}"`);
    
    // Ejemplo de HMAC
    console.log('\n🔐 Ejemplo de HMAC:');
    const hmacKey = 'clave-secreta-para-hmac';
    const hmacResult = CryptoLib.Hash.hmac(sampleText, hmacKey, 'sha256');
    console.log(`Texto: "${sampleText}"`);
    console.log(`Clave: "${hmacKey}"`);
    console.log(`HMAC-SHA256: ${hmacResult}`);
    
    // Ejemplo de cifrado AES adicional
    console.log('\n🔐 Ejemplo de cifrado AES adicional:');
    const aes128Key = CryptoLib.Symmetric.generateAESKey(128);
    const aes128Message = 'Mensaje para AES-128';
    const aes128Encrypted = CryptoLib.Symmetric.aesEncrypt(aes128Message, aes128Key, 'aes-128-cbc');
    const aes128Decrypted = CryptoLib.Symmetric.aesDecrypt(aes128Encrypted, aes128Key);
    console.log(`Mensaje: "${aes128Message}"`);
    console.log(`Clave AES-128: ${aes128Key}`);
    console.log(`Cifrado: ${aes128Encrypted.encrypted}`);
    console.log(`Descifrado: "${aes128Decrypted}"`);
    console.log(`Verificación: ${aes128Message === aes128Decrypted}`);
    
    // Ejemplo de cifrado AES con base64
    console.log('\n🔐 Ejemplo de cifrado AES con base64:');
    const aes192Key = CryptoLib.Symmetric.generateAESKey(192);
    const aes192Message = 'Mensaje para AES-192 con base64';
    const aes192Encrypted = CryptoLib.Symmetric.aesEncrypt(aes192Message, aes192Key, 'aes-192-cbc', 'base64');
    const aes192Decrypted = CryptoLib.Symmetric.aesDecrypt(aes192Encrypted, aes192Key, 'aes-192-cbc', 'base64');
    console.log(`Mensaje: "${aes192Message}"`);
    console.log(`Clave AES-192: ${aes192Key}`);
    console.log(`Cifrado: ${aes192Encrypted.encrypted}`);
    console.log(`Descifrado: "${aes192Decrypted}"`);
    console.log(`Verificación: ${aes192Message === aes192Decrypted}`);
    
    // Ejemplo de firma digital
    console.log('\n✍️ Ejemplo de firma digital:');
    const documentToSign = 'Documento importante para firmar';
    const signature = CryptoLib.Asymmetric.rsaSign(documentToSign, rsa2048.privateKey, 'sha256');
    const isSignatureValid = CryptoLib.Asymmetric.rsaVerify(documentToSign, signature, rsa2048.publicKey, 'sha256');
    console.log(`Documento: "${documentToSign}"`);
    console.log(`Firma: ${signature}`);
    console.log(`Verificación: ${isSignatureValid}`);
    
    // Ejemplo de fingerprint de clave pública
    console.log('\n👆 Ejemplo de fingerprint de clave pública:');
    const fingerprint = CryptoLib.Asymmetric.getPublicKeyFingerprint(rsa2048.publicKey, 'sha256');
    console.log(`Fingerprint SHA-256: ${fingerprint}`);
    
    console.log('\n🎉 ¡Demostración completada exitosamente!');
    console.log('\n💡 Para más información, consulta el README.md');
    console.log('🧪 Para ejecutar los tests: npm test');
    
  } catch (error) {
    console.error('\n❌ Error en la ejecución:', error.message);
    console.error('Stack trace:', error.stack);
    process.exit(1);
  }
}

/**
 * Función para mostrar ayuda
 */
function showHelp() {
  console.log('🔐 Librería Criptográfica en JavaScript');
  console.log('');
  console.log('Uso:');
  console.log('  node main.js          Ejecuta la demostración completa');
  console.log('  node main.js --help   Muestra esta ayuda');
  console.log('');
  console.log('Comandos disponibles:');
  console.log('  npm test              Ejecuta los tests unitarios');
  console.log('  npm run test:watch    Ejecuta tests en modo watch');
  console.log('  npm run test:coverage Ejecuta tests con cobertura');
  console.log('');
  console.log('Para más información, consulta el README.md');
}

// Verificar argumentos de línea de comandos
if (process.argv.includes('--help') || process.argv.includes('-h')) {
  showHelp();
  process.exit(0);
}

// Ejecutar función principal
if (require.main === module) {
  main().catch(error => {
    console.error('Error fatal:', error);
    process.exit(1);
  });
}

module.exports = { main, showHelp };

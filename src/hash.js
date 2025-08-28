/**
 * Módulo de algoritmos de hash
 */

const crypto = require('crypto');
const CryptoUtils = require('./utils');

class Hash {
  /**
   * Calcula el hash MD5 de un string
   * @param {string} input - String de entrada
   * @returns {string} Hash MD5 en formato hexadecimal
   */
  static md5(input) {
    const buffer = CryptoUtils.stringToBuffer(input);
    return crypto.createHash('md5').update(buffer).digest('hex');
  }

  /**
   * Calcula el hash SHA-1 de un string
   * @param {string} input - String de entrada
   * @returns {string} Hash SHA-1 en formato hexadecimal
   */
  static sha1(input) {
    const buffer = CryptoUtils.stringToBuffer(input);
    return crypto.createHash('sha1').update(buffer).digest('hex');
  }

  /**
   * Calcula el hash SHA-256 de un string
   * @param {string} input - String de entrada
   * @returns {string} Hash SHA-256 en formato hexadecimal
   */
  static sha256(input) {
    const buffer = CryptoUtils.stringToBuffer(input);
    return crypto.createHash('sha256').update(buffer).digest('hex');
  }

  /**
   * Calcula el hash SHA-512 de un string
   * @param {string} input - String de entrada
   * @returns {string} Hash SHA-512 en formato hexadecimal
   */
  static sha512(input) {
    const buffer = CryptoUtils.stringToBuffer(input);
    return crypto.createHash('sha512').update(buffer).digest('hex');
  }

  /**
   * Calcula el hash SHA-384 de un string
   * @param {string} input - String de entrada
   * @returns {string} Hash SHA-384 en formato hexadecimal
   */
  static sha384(input) {
    const buffer = CryptoUtils.stringToBuffer(input);
    return crypto.createHash('sha384').update(buffer).digest('hex');
  }

  /**
   * Calcula el hash RIPEMD-160 de un string
   * @param {string} input - String de entrada
   * @returns {string} Hash RIPEMD-160 en formato hexadecimal
   */
  static ripemd160(input) {
    const buffer = CryptoUtils.stringToBuffer(input);
    return crypto.createHash('ripemd160').update(buffer).digest('hex');
  }

  /**
   * Calcula el hash con salt (HMAC)
   * @param {string} input - String de entrada
   * @param {string} salt - Salt para el hash
   * @param {string} algorithm - Algoritmo de hash (default: sha256)
   * @returns {string} Hash con salt en formato hexadecimal
   */
  static hmac(input, salt, algorithm = 'sha256') {
    const inputBuffer = CryptoUtils.stringToBuffer(input);
    const saltBuffer = CryptoUtils.stringToBuffer(salt);
    return crypto.createHmac(algorithm, saltBuffer).update(inputBuffer).digest('hex');
  }

  /**
   * Calcula el hash de un archivo (simulado con string)
   * @param {string} content - Contenido del archivo
   * @param {string} algorithm - Algoritmo de hash (default: sha256)
   * @returns {string} Hash del archivo en formato hexadecimal
   */
  static fileHash(content, algorithm = 'sha256') {
    const buffer = CryptoUtils.stringToBuffer(content);
    return crypto.createHash(algorithm).update(buffer).digest('hex');
  }

  /**
   * Verifica si un hash coincide con un input
   * @param {string} input - String de entrada
   * @param {string} hash - Hash a verificar
   * @param {string} algorithm - Algoritmo de hash (default: sha256)
   * @returns {boolean} True si el hash coincide
   */
  static verify(input, hash, algorithm = 'sha256') {
    const calculatedHash = this[algorithm](input);
    return calculatedHash === hash;
  }

  /**
   * Genera un hash con salt aleatorio
   * @param {string} input - String de entrada
   * @param {string} algorithm - Algoritmo de hash (default: sha256)
   * @returns {object} Objeto con hash y salt
   */
  static generateHashWithSalt(input, algorithm = 'sha256') {
    const salt = CryptoUtils.generateSalt();
    const hash = this.hmac(input, salt, algorithm);
    return { hash, salt };
  }

  /**
   * Verifica un hash con salt
   * @param {string} input - String de entrada
   * @param {string} hash - Hash a verificar
   * @param {string} salt - Salt usado
   * @param {string} algorithm - Algoritmo de hash (default: sha256)
   * @returns {boolean} True si el hash coincide
   */
  static verifyWithSalt(input, hash, salt, algorithm = 'sha256') {
    const calculatedHash = this.hmac(input, salt, algorithm);
    return calculatedHash === hash;
  }

  /**
   * Lista todos los algoritmos de hash disponibles
   * @returns {Array} Array con nombres de algoritmos
   */
  static getAvailableAlgorithms() {
    return ['md5', 'sha1', 'sha256', 'sha384', 'sha512', 'ripemd160'];
  }
}

module.exports = Hash;

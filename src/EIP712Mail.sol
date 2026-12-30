// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title EIP712Mail
/// @notice EIP-712 typed structured data signing: ek `Mail` struct sign hota hai aur
///         contract usay verify karke execute (record) karta hai.
/// @dev EIP-191 se farq: yahan user ko wallet mein saaf structured data dikhta hai
///      (from, to, contents, nonce), aur signature domain separator ki wajah se sirf
///      isi contract + isi chain par valid hoti hai. Final digest:
///      keccak256("\x19\x01" || domainSeparator || hashStruct(mail))
contract EIP712Mail {
    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/
    error EIP712Mail__InvalidSignatureLength();
    error EIP712Mail__InvalidSignature();
    error EIP712Mail__NonceAlreadyUsed();

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/
    event MailExecuted(address indexed from, address indexed to, uint256 indexed nonce, string contents);

    /*//////////////////////////////////////////////////////////////
                                  TYPES
    //////////////////////////////////////////////////////////////*/
    struct Mail {
        address from;
        address to;
        string contents;
        uint256 nonce;
    }

    /*//////////////////////////////////////////////////////////////
                            STATE VARIABLES
    //////////////////////////////////////////////////////////////*/
    string public constant NAME = "EIP712Mail";
    string public constant VERSION = "1";

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant MAIL_TYPEHASH = keccak256("Mail(address from,address to,string contents,uint256 nonce)");

    /// @notice Replay protection: har (sender, nonce) sirf ek dafa execute ho sakta hai.
    mapping(address sender => mapping(uint256 nonce => bool used)) public usedNonces;
    /// @notice Har recipient ko mili aakhri mail ka contents (demo record).
    mapping(address recipient => string contents) public lastMailContents;

    /*//////////////////////////////////////////////////////////////
                            DOMAIN SEPARATOR
    //////////////////////////////////////////////////////////////*/

    /// @notice EIP-712 domain separator: name, version, chainId aur ye contract.
    /// @dev Har dafa fresh compute hota hai taake chain fork par chainId badal jaye
    ///      to purani signatures khud invalid ho jayein.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(NAME)), keccak256(bytes(VERSION)), block.chainid, address(this))
        );
    }

    /*//////////////////////////////////////////////////////////////
                              HASHING
    //////////////////////////////////////////////////////////////*/

    /// @notice Mail struct ka hash (hashStruct). String pehle hash hoti hai,
    ///         EIP-712 rule: dynamic types ka keccak256 liya jata hai.
    function hashMail(Mail memory _mail) public pure returns (bytes32) {
        return keccak256(abi.encode(MAIL_TYPEHASH, _mail.from, _mail.to, keccak256(bytes(_mail.contents)), _mail.nonce));
    }

    /// @notice Final EIP-712 digest jis par wallet signature banata hai.
    /// @dev "\x19\x01" EIP-191 ka version byte hai jo EIP-712 ke liye reserved hai.
    function getDigest(Mail memory _mail) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), hashMail(_mail)));
    }

    /*//////////////////////////////////////////////////////////////
                           SIGNATURE FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /// @notice 65-byte signature ko r, s, v mein torta hai.
    function splitSignature(bytes memory _signature) public pure returns (bytes32 r, bytes32 s, uint8 v) {
        if (_signature.length != 65) {
            revert EIP712Mail__InvalidSignatureLength();
        }
        assembly {
            r := mload(add(_signature, 32))
            s := mload(add(_signature, 64))
            v := byte(0, mload(add(_signature, 96)))
        }
    }

    /// @notice Mail + signature se signer ka address recover karta hai.
    function recoverSigner(Mail memory _mail, bytes memory _signature) public view returns (address) {
        (bytes32 r, bytes32 s, uint8 v) = splitSignature(_signature);
        return ecrecover(getDigest(_mail), v, r, s);
    }

    /// @notice True agar signature waqai mail.from ne is mail par ki thi.
    function verify(Mail memory _mail, bytes memory _signature) public view returns (bool) {
        return recoverSigner(_mail, _signature) == _mail.from;
    }

    /*//////////////////////////////////////////////////////////////
                             EXECUTION
    //////////////////////////////////////////////////////////////*/

    /// @notice Signed mail ko execute (record) karta hai. Koi bhi submit kar sakta hai
    ///         (relayer model) — authority signature se aati hai, msg.sender se nahi.
    /// @dev Nonce ek dafa use ho jaye to wahi signature dobara nahi chal sakti (replay).
    function executeMail(Mail memory _mail, bytes memory _signature) external {
        if (usedNonces[_mail.from][_mail.nonce]) {
            revert EIP712Mail__NonceAlreadyUsed();
        }
        if (!verify(_mail, _signature)) {
            revert EIP712Mail__InvalidSignature();
        }
        usedNonces[_mail.from][_mail.nonce] = true;
        lastMailContents[_mail.to] = _mail.contents;
        emit MailExecuted(_mail.from, _mail.to, _mail.nonce, _mail.contents);
    }
}

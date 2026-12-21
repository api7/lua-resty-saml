xmlSecTransformCtx* saml_sign_binary(xmlSecKey* key, xmlSecTransformId transform_id, unsigned char* data, size_t data_len) {
  xmlSecTransformCtx* ctx = xmlSecTransformCtxCreate();
  if (ctx == NULL) {
    saml_log("transform ctx create failed");
    return NULL;
  }

  if (xmlSecTransformCtxInitialize(ctx) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("transform ctx create failed");
    return NULL;
  }

  if (xmlSecPtrListAdd(&ctx->enabledTransforms, (void*)transform_id) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("transform enable failed");
    return NULL;
  }

  xmlSecTransform* transform = xmlSecTransformCtxCreateAndAppend(ctx, transform_id);
  if (transform == NULL) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("transform add to context failed");
    return NULL;
  }

  transform->operation = xmlSecTransformOperationSign;

  if (xmlSecTransformSetKey(transform, key) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("set key failed");
    return NULL;
  }

  if (xmlSecTransformCtxBinaryExecute(ctx, data, data_len) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("signature execution failed");
    return NULL;
  }

  if (ctx->status != xmlSecTransformStatusFinished) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("signature status unknown");
    return NULL;
  }

  return ctx;
}


int saml_verify_binary(xmlSecKey* cert, xmlSecTransformId transform_id, unsigned char* data, size_t data_len, unsigned char* sig, size_t sig_len) {
  if ((transform_id->usage & xmlSecTransformUsageSignatureMethod) == 0) {
    saml_log("transform is not a signature method");
    return -1;
  }

  xmlSecTransformCtx* ctx = xmlSecTransformCtxCreate();
  if (ctx == NULL) {
    saml_log("transform ctx create failed");
    return -1;
  }

  if (xmlSecTransformCtxInitialize(ctx) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("transform ctx create failed");
    return -1;
  }

  if (xmlSecPtrListAdd(&ctx->enabledTransforms, (void*)transform_id) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("transform enable failed");
    return -1;
  }

  xmlSecTransform* transform = xmlSecTransformCtxCreateAndAppend(ctx, transform_id);
  if (transform == NULL) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("transform add to context failed");
    return -1;
  }

  transform->operation = xmlSecTransformOperationVerify;

  if (xmlSecTransformSetKey(transform, cert) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("set key failed");
    return -1;
  }

  if (xmlSecTransformCtxBinaryExecute(ctx, data, data_len) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("binary execution failed");
    return -1;
  }

  if (ctx->status != xmlSecTransformStatusFinished) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("transform context status unknown");
    return -1;
  }

  if (xmlSecTransformVerify(transform, sig, sig_len, ctx) < 0) {
    xmlSecTransformCtxDestroy(ctx);
    saml_log("transform verify failed");
    return -1;
  }

  int status = transform->status == xmlSecTransformStatusOk ? 0 : 1;
  xmlSecTransformCtxDestroy(ctx);
  return status;
}


static void add_id(xmlDoc* doc, xmlNode* node, const xmlChar* name) {
  xmlAttr* attr = node->properties;
  while (attr != NULL) {
    if (xmlStrEqual(attr->name, name) == 1) {
      xmlChar* value = xmlNodeListGetString(doc, attr->children, 1);
      if (value != NULL) {
        xmlAddID(NULL, doc, value, attr);
      }
      return;
    }
    attr = attr->next;
  }
}


int saml_sign_doc(xmlSecKey* key, xmlSecTransformId transform_id, xmlDoc* doc, saml_doc_opts_t* opts) {
  xmlNode* root = xmlDocGetRootElement(doc);
  if (root == NULL) {
    saml_log("no root node");
    return 1;
  }

  const xmlChar uri[80] = "#\0";
  if (opts->id_attr != NULL) {
    xmlChar* id = xmlGetProp(root, opts->id_attr);
    if (id == NULL) {
      saml_log("no ID property on document root");
      return 1;
    }
    strncat((char*)uri, (char*)id, sizeof(uri) - 2);
    xmlFree(id);
    add_id(doc, root, opts->id_attr);
  }

  // <dsig:Signature/>
  xmlNode* sig = xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, transform_id, NULL);
  if (sig == NULL) {
    saml_log("create signature template failed");
    return -1;
  }

  if (opts->insert_after_ns != NULL && opts->insert_after_el != NULL) {
    xmlNode* target = xmlSecFindNode(root, opts->insert_after_el, opts->insert_after_ns);
    if (target == NULL) {
      saml_log("insertion point node not found");
      return 1;
    }

    if (xmlAddNextSibling(target, sig) == NULL) {
      saml_log("adding signature node failed");
      return -1;
    }
  } else {
    xmlAddChild(root, sig);
  }

  // <dsig:Reference/>
  xmlNode* ref = xmlSecTmplSignatureAddReference(sig, xmlSecTransformSha1Id, NULL, (opts->id_attr == NULL) ? NULL : uri, NULL);
  if (ref == NULL) {
    saml_log("add reference to signature template failed");
    return -1;
  }

  if (xmlSecTmplReferenceAddTransform(ref, xmlSecTransformEnvelopedId) == NULL) {
    saml_log("add enveloped transform to reference failed");
    return -1;
  }

  if (xmlSecTmplReferenceAddTransform(ref, xmlSecTransformExclC14NId) == NULL) {
    saml_log("add c14n transform to reference failed");
    return -1;
  }

  // <dsig:KeyInfo/>
  xmlNode* key_info = xmlSecTmplSignatureEnsureKeyInfo(sig, NULL);
  if (key_info == NULL) {
    saml_log("add key info to sign node failed");
    return -1;
  }
 
  // <dsig:X509Data/>
  xmlNode* x509_data = xmlSecTmplKeyInfoAddX509Data(key_info);
  if (x509_data == NULL) {
    saml_log("add x509 data to node failed");
    return -1;
  }

  if (xmlSecTmplX509DataAddCertificate(x509_data) == NULL) {
    saml_log("add x509 cert to node failed");
    return -1;
  }

  xmlSecDSigCtx* ctx = xmlSecDSigCtxCreate(NULL);
  if (ctx == NULL) {
    saml_log("create signature context failed");
    return -1;
  }

  ctx->signKey = key;
  int res = xmlSecDSigCtxSign(ctx, sig);
  ctx->signKey = NULL; // The signKey is lua userdata, so xmlsec should not manage it

  if (res < 0) {
    xmlSecDSigCtxDestroy(ctx);
    saml_log("sign failed");
    return -1;
  }

  int status = ctx->status == xmlSecDSigStatusSucceeded ? 0 : -1;
  xmlSecDSigCtxDestroy(ctx);
  return status;
}


// The algorithms SAML signatures use (SAML Core 5.4). xmlsec runs Reference
// transforms before it checks SignatureValue, so any other one (XPath, XSLT)
// would run for a message nobody signed.
static const char* C14N_HREFS[] = {
  "http://www.w3.org/2001/10/xml-exc-c14n#",
  "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
  "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
  "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
  "http://www.w3.org/2006/12/xml-c14n11",
  "http://www.w3.org/2006/12/xml-c14n11#WithComments",
  NULL,
};

static const char* TRANSFORM_HREFS[] = {
  "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
  NULL,
};

static const char* DIGEST_HREFS[] = {
  "http://www.w3.org/2000/09/xmldsig#sha1",
  "http://www.w3.org/2001/04/xmldsig-more#sha224",
  "http://www.w3.org/2001/04/xmlenc#sha256",
  "http://www.w3.org/2001/04/xmldsig-more#sha384",
  "http://www.w3.org/2001/04/xmlenc#sha512",
  NULL,
};

static const char* SIGNATURE_HREFS[] = {
  "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224",
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
  "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
  "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
  "http://www.w3.org/2009/xmldsig11#dsa-sha256",
  NULL,
};


// Enable each href this xmlsec build knows. 0 on success.
static int enable_transforms(xmlSecDSigCtx* ctx, const char** hrefs, int reference) {
  for (int i = 0; hrefs[i] != NULL; i++) {
    xmlSecTransformId id = xmlSecTransformIdListFindByHref(xmlSecTransformIdsGet(), (const xmlChar*)hrefs[i], xmlSecTransformUsageAny);
    if (id == xmlSecTransformIdUnknown) {
      continue;
    }
    int res = reference ? xmlSecDSigCtxEnableReferenceTransform(ctx, id)
                        : xmlSecDSigCtxEnableSignatureTransform(ctx, id);
    if (res < 0) {
      return -1;
    }
  }
  return 0;
}


// Verify sig with this key alone. 0 valid, 1 invalid, -1 error.
static int verify_sig_with_key(xmlSecKey* key, xmlNode* sig) {
  xmlSecDSigCtx* ctx = xmlSecDSigCtxCreate(NULL);
  if (ctx == NULL) {
    saml_log("create signature context failed");
    return -1;
  }

  // backs up signed_info_plain
  if (enable_transforms(ctx, C14N_HREFS, 1) < 0 ||
      enable_transforms(ctx, TRANSFORM_HREFS, 1) < 0 ||
      enable_transforms(ctx, DIGEST_HREFS, 1) < 0 ||
      enable_transforms(ctx, C14N_HREFS, 0) < 0 ||
      enable_transforms(ctx, SIGNATURE_HREFS, 0) < 0) {
    xmlSecDSigCtxDestroy(ctx);
    saml_log("enable transforms failed");
    return -1;
  }

  // SAML uses no Manifest, and its References would run transforms too
  ctx->flags |= XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS;

  //ctx->enabledReferenceUris = xmlSecTransformUriTypeNone & xmlSecTransformUriTypeEmpty & xmlSecTransformUriTypeSameDocument;
  ctx->enabledReferenceUris = 0x0003;

  // A preset key makes xmlsec skip the message's KeyInfo.
  ctx->signKey = key;
  int res = xmlSecDSigCtxVerify(ctx, sig);
  ctx->signKey = NULL; // owned by the keys manager

  int status = res < 0 ? -1 : (ctx->status == xmlSecDSigStatusSucceeded ? 0 : 1);
  xmlSecDSigCtxDestroy(ctx);
  return status;
}


static int is_dsig_el(xmlNode* node, const xmlChar* name) {
  return node->type == XML_ELEMENT_NODE &&
         xmlStrEqual(node->name, name) == 1 &&
         node->ns != NULL &&
         xmlStrEqual(node->ns->href, xmlSecDSigNs) == 1;
}


static int algorithm_in(xmlNode* node, const char** hrefs, const char** more) {
  xmlChar* href = xmlGetProp(node, xmlSecAttrAlgorithm);
  int found = 0;
  for (int i = 0; href != NULL && !found && hrefs[i] != NULL; i++) {
    found = xmlStrEqual(href, (const xmlChar*)hrefs[i]);
  }
  for (int i = 0; href != NULL && !found && more != NULL && more[i] != NULL; i++) {
    found = xmlStrEqual(href, (const xmlChar*)more[i]);
  }
  if (href != NULL) {
    xmlFree(href);
  }
  return found;
}


static xmlChar* fragment_id(xmlChar* fragment);

// Empty, an ID, or the XPointer spelling of either. xmlsec pastes a bare ID
// into xpointer(id('...')) unescaped, so the ID must be an NCName (xs:ID is).
static int uri_plain(xmlNode* ref) {
  xmlChar* uri = xmlGetProp(ref, (const xmlChar*)"URI");
  if (uri == NULL) {
    return 1;
  }

  int plain = 0;
  if (uri[0] == '\0' || xmlStrEqual(uri, (const xmlChar*)"#xpointer(/)") == 1) {
    plain = 1;
  } else if (uri[0] == '#') {
    xmlChar* id = fragment_id(uri + 1);
    plain = id != NULL && xmlValidateNCName(id, 0) == 0;
  }
  xmlFree(uri);
  return plain;
}


// xmlsec runs every Reference and transform before it checks the
// signature, so cap how many an unsigned message can ask for.
#define MAX_REFERENCES 8
#define MAX_TRANSFORMS 4

// Whether SignedInfo uses only the algorithms above, plain Reference URIs,
// and no more References or transforms than the caps above.
static int signed_info_plain(xmlNode* sig) {
  xmlNode* info = xmlSecFindNode(sig, xmlSecNodeSignedInfo, xmlSecDSigNs);
  if (info == NULL) {
    return 0;
  }

  int refs = 0;
  for (xmlNode* el = info->children; el != NULL; el = el->next) {
    if (is_dsig_el(el, xmlSecNodeCanonicalizationMethod)) {
      if (!algorithm_in(el, C14N_HREFS, NULL)) {
        return 0;
      }
    } else if (is_dsig_el(el, xmlSecNodeSignatureMethod)) {
      if (!algorithm_in(el, SIGNATURE_HREFS, NULL)) {
        return 0;
      }
    } else if (is_dsig_el(el, xmlSecNodeReference)) {
      if (++refs > MAX_REFERENCES || !uri_plain(el)) {
        return 0;
      }
      int transforms = 0;
      for (xmlNode* child = el->children; child != NULL; child = child->next) {
        if (is_dsig_el(child, xmlSecNodeDigestMethod) && !algorithm_in(child, DIGEST_HREFS, NULL)) {
          return 0;
        }
        if (!is_dsig_el(child, xmlSecNodeTransforms)) {
          continue;
        }
        for (xmlNode* t = child->children; t != NULL; t = t->next) {
          if (is_dsig_el(t, xmlSecNodeTransform) &&
              (++transforms > MAX_TRANSFORMS || !algorithm_in(t, C14N_HREFS, TRANSFORM_HREFS))) {
            return 0;
          }
        }
      }
    }
  }
  return 1;
}


// Verify with the keys the manager holds, never a key or certificate
// the message carries.
int saml_verify_doc(xmlSecKeysMngr* mngr, xmlDoc* doc, saml_doc_opts_t* opts) {
  xmlNode* root = xmlDocGetRootElement(doc);
  if (root == NULL) {
    return 1;
  }

  if (opts->id_attr != NULL) {
    add_id(doc, root, opts->id_attr);
  }

  xmlNode* sig = xmlSecFindNode(root, xmlSecNodeSignature, xmlSecDSigNs);
  if (sig == NULL) {
    return 1;
  }

  if (!signed_info_plain(sig)) {
    saml_log("signature uses an algorithm or reference SAML does not");
    return 1;
  }

  xmlSecKeyStore* store = xmlSecKeysMngrGetKeysStore(mngr);
  if (store == NULL || !xmlSecKeyStoreCheckId(store, xmlSecSimpleKeysStoreId)) {
    saml_log("keys manager has no key store");
    return -1;
  }

  xmlSecPtrList* keys = xmlSecSimpleKeysStoreGetKeys(store);
  xmlSecSize size = keys == NULL ? 0 : xmlSecPtrListGetSize(keys);
  if (size == 0) {
    saml_log("keys manager has no key");
    return -1;
  }

  int status = -1;
  for (xmlSecSize i = 0; i < size; i++) {
    xmlSecKey* key = (xmlSecKey*)xmlSecPtrListGetItem(keys, i);
    if (key == NULL) {
      continue;
    }

    int res = verify_sig_with_key(key, sig);
    if (res == 0) {
      return 0;
    }
    if (res == 1) {
      status = 1;
    }
  }

  if (status < 0) {
    saml_log("signature verify failed");
  }
  return status;
}


// The ID a same-document fragment names, or NULL if it names something else.
// xmlsec accepts the XPointer spelling of a same-document reference as well as
// the barename SAML prescribes, so reduce xpointer(id('x')) to x. Writes into
// fragment and returns a pointer inside it.
static xmlChar* fragment_id(xmlChar* fragment) {
  static const char PREFIX[] = "xpointer(id(";
  const int prefix_len = (int)sizeof(PREFIX) - 1;

  if (xmlStrncmp(fragment, (const xmlChar*)PREFIX, prefix_len) != 0) {
    return fragment;
  }

  xmlChar* id = fragment + prefix_len;
  xmlChar quote = id[0];
  if (quote != '\'' && quote != '"') {
    return NULL;
  }
  id++;

  xmlChar* end = (xmlChar*)xmlStrchr(id, quote);
  if (end == NULL || xmlStrEqual(end + 1, (const xmlChar*)"))") != 1) {
    return NULL;
  }
  *end = '\0';
  return id;
}


// The element one Reference protects. Verification restricts Reference URIs to
// same-document ("#...") or whole-document (empty) forms, so no other shape is
// expected. A fragment libxml2 cannot resolve is treated as covering nothing:
// verification just succeeded through the same ID table, so a miss here means
// the safe reading is no coverage.
static xmlNode* reference_target(xmlDoc* doc, xmlNode* ref) {
  xmlChar* uri = xmlGetProp(ref, (const xmlChar*)"URI");
  if (uri == NULL || uri[0] == '\0') {
    if (uri != NULL) {
      xmlFree(uri);
    }
    return xmlDocGetRootElement(doc);
  }

  xmlNode* target = NULL;
  if (uri[0] == '#') {
    if (xmlStrEqual(uri + 1, (const xmlChar*)"xpointer(/)") == 1) {
      target = xmlDocGetRootElement(doc);
    } else {
      xmlChar* id = fragment_id(uri + 1);
      xmlAttr* id_attr = id == NULL ? NULL : xmlGetID(doc, id);
      if (id_attr != NULL) {
        target = id_attr->parent;
      }
    }
  }
  xmlFree(uri);
  return target;
}


// Whether the verified signature covers node. One SignedInfo can carry a
// Reference per assertion and xmlsec verifies every one of them, so consider
// them all. References outside SignedInfo (in a Manifest, say) are not
// themselves verified, so only its direct children count.
static int signature_covers(xmlDoc* doc, xmlNode* sig, xmlNode* node) {
  xmlNode* info = xmlSecFindNode(sig, xmlSecNodeSignedInfo, xmlSecDSigNs);
  if (info == NULL) {
    return 0;
  }
  for (xmlNode* ref = info->children; ref != NULL; ref = ref->next) {
    if (ref->type != XML_ELEMENT_NODE ||
        xmlStrEqual(ref->name, xmlSecNodeReference) != 1 ||
        ref->ns == NULL ||
        xmlStrEqual(ref->ns->href, xmlSecDSigNs) != 1) {
      continue;
    }
    if (reference_target(doc, ref) == node) {
      return 1;
    }
  }
  return 0;
}


// Leave the document with nothing a reader can read that the verified signature
// does not cover, and say whether that was possible at all.
//
// Identity is read from /samlp:Response/saml:Assertion, i.e. only from an
// assertion that is a direct child of the root message. saml_verify_doc checks
// one Signature but not that it covers the assertion a reader will pick, so
// remove every top-level assertion that signature leaves out. A signature over
// the whole message covers all of them. The removed nodes are siblings, so
// freeing one never dangles another.
//
// A message that carries no assertion has nothing to confine this way, and
// samlp:Extensions takes elements of any other namespace, so a signed assertion
// parked there satisfies saml_verify_doc while the message around it stays the
// sender's to write. Such a message is only trustworthy signed whole.
static int bind_identity_to_signature(xmlDoc* doc) {
  xmlNode* root = xmlDocGetRootElement(doc);
  if (root == NULL) {
    return 0;
  }
  xmlNode* sig = xmlSecFindNode(root, xmlSecNodeSignature, xmlSecDSigNs);
  if (sig != NULL && signature_covers(doc, sig, root)) {
    return 1;
  }
  // matching the name alone is enough because schema validation, which runs
  // before any of this, has already refused a root in another namespace
  if (xmlStrEqual(root->name, (const xmlChar*)"Response") != 1) {
    return 0;
  }
  xmlNode* child = root->children;
  while (child != NULL) {
    xmlNode* next = child->next;
    if (is_saml_assertion(child) && (sig == NULL || !signature_covers(doc, sig, child))) {
      xmlUnlinkNode(child);
      xmlFreeNode(child);
    }
    child = next;
  }
  return 1;
}

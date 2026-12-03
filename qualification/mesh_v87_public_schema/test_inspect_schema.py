"""Offline adversarial controls for vendor-schema facts-only inspector."""
import copy
import json
import unittest
import inspect_schema as a

def schema():
    return {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "type": "object", "properties": {
        "schema_version": {"const": "8.7"},
        "nodes": {
          "type": "array",
          "items": {"type": "object", "properties": {
            "uid": {"type": "string"},
            "node_interfaces": {
              "type": "array",
              "items": {"type": "object", "properties": {
                "node_links": {"type": "array"}
              }}
            }
          }}
        }
      }
    }

class SourceInspectorTests(unittest.TestCase):
    def test_nested_fields_and_root(self):
        raw = json.dumps(schema()).encode()
        result = a.evaluate(raw, "https://fritz.support/", "a"*40)
        self.assertEqual(result["qualification"], "PASS_PUBLIC_SCHEMA_FIELD_CENSUS")
        self.assertEqual(result["requiredFieldNamesAbsent"], [])
        self.assertTrue(result["fieldDeclarations"]["schema_version"])
        self.assertTrue(result["fieldDeclarations"]["node_links"])
        self.assertTrue(result["fieldDeclarations"]["node_interfaces"])
        self.assertEqual(result["configurationMutationAuthority"], "NONE")
        self.assertFalse(result["originalSchemaUploaded"])

    def test_duplicate_schema_key_rejected(self):
        with self.assertRaises(a.Refusal):
            a.read_schema(b'{"a":1,"a":2}')

    def test_invalid_json_utf8_and_root_rejected(self):
        for content in (b'null', b'\xff', b'{broken}', b''):
            with self.subTest(content=content):
                with self.assertRaises(a.Refusal):
                    a.read_schema(content)

    def test_oversize_input_rejected(self):
        with self.assertRaisesRegex(a.Refusal, "INVALID_SCHEMA_SIZE"):
            a.read_schema(b' '*(a.MAX_SCHEMA_BYTES+1))

    def test_missing_field_no_success_claim(self):
        corrupted=schema()
        del corrupted["properties"]["nodes"]
        result=a.evaluate(json.dumps(corrupted).encode(), "https://fritz.support/", "b"*40)
        self.assertEqual(result["qualification"],"NOT_QUALIFIED_REQUIRED_FIELDS_ABSENT")
        self.assertIn("nodes", result["requiredFieldNamesAbsent"])

    def test_enum_is_bounded_without_source_bodies(self):
        doc=schema()
        doc["properties"]["nodes"]["enum"]= ["allowed"]*100 + [{"secret":"do not publish"}]
        result=a.evaluate(json.dumps(doc).encode(),"public","c"*40)
        self.assertEqual(result["qualification"],"PASS_PUBLIC_SCHEMA_FIELD_CENSUS")
        self.assertNotIn("secret",json.dumps(result))
        self.assertFalse(result["privateSourceCopied"])

    def test_deep_schema_traversal_fail_closed(self):
        nested=schema()
        for _ in range(a.MAX_DEPTH+4):
            nested={"allOf":[nested]}
        with self.assertRaisesRegex(a.Refusal,"SCHEMA_TRAVERSAL_BUDGET"):
            a.discover_fields(nested)

    def test_semantic_source_replaced_not_silently_equivalent(self):
        original = json.dumps(schema()).encode()
        changed = original.replace(b'8.7',b'8.8')
        a1=a.evaluate(original,"public","c"*40)
        a2=a.evaluate(changed,"public","c"*40)
        self.assertNotEqual(a1["sourceSha256"],a2["sourceSha256"])

if __name__=="__main__":
    unittest.main(verbosity=2)

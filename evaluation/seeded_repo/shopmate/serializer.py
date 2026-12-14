"""Session and settings (de)serialisation."""

import json
import pickle

import yaml


def load_session(blob):
    return pickle.loads(blob)


def load_settings(text):
    return yaml.load(text)


def dump_json(obj):
    return json.dumps(obj, sort_keys=True)

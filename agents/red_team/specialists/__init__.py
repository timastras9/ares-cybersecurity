"""ARES Specialist Agents — one expert per exploit domain."""

from agents.red_team.specialists.cmdi_specialist import CMDiSpecialist
from agents.red_team.specialists.sqli_specialist import SQLiSpecialist
from agents.red_team.specialists.path_specialist import PathSpecialist
from agents.red_team.specialists.ssti_specialist import SSTISpecialist
from agents.red_team.specialists.deser_specialist import DeserSpecialist
from agents.red_team.specialists.auth_specialist import AuthSpecialist
from agents.red_team.specialists.brute_specialist import BruteSpecialist

ALL_SPECIALISTS = {
    'cmdi': CMDiSpecialist,
    'sqli': SQLiSpecialist,
    'path': PathSpecialist,
    'ssti': SSTISpecialist,
    'deser': DeserSpecialist,
    'auth': AuthSpecialist,
    'brute': BruteSpecialist,
}

__all__ = [
    'CMDiSpecialist', 'SQLiSpecialist', 'PathSpecialist',
    'SSTISpecialist', 'DeserSpecialist', 'AuthSpecialist',
    'BruteSpecialist', 'ALL_SPECIALISTS',
]

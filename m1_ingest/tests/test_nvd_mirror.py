from app.nvd_mirror import resume_point


def test_resume_points():
    assert resume_point(None) == (None, 0, None)
    # rueckwaerts laufender Import: Ende und Untergrenze
    assert resume_point({"mirror_end": 6000, "mirror_floor": 0, "mirror_started": "t"}) == (6000, 0, "t")
    # Stand der alten, vorwaerts laufenden Fassung: alles darunter ist geladen
    assert resume_point({"mirror_index": 4000, "mirror_started": "t"}) == (None, 4000, "t")
    # fertiger Import beginnt nicht von vorn (wird ueber is_complete gar nicht erst gestartet)
    assert resume_point({"mirror": True, "last_modified": "t"}) == (None, 0, None)
